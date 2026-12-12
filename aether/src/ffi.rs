use std::any::Any;
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::{IpAddr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::FutureExt;
use parking_lot::Mutex;
use serde_json::{json, Value};

use crate::account::Identity;
use crate::api;
use crate::context::{EventCallback, InstanceContext};
use crate::egress::ProtectFdWithContextCallback;
use crate::zerotrust;

/// Process-wide C log callback. `level`: 1=error, 2=warn, 3=info, 4=debug, 5=trace.
pub type LogCallback =
    extern "C" fn(user_data: *mut c_void, level: i32, target: *const c_char, message: *const c_char);

static LOG_CB: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());
static LOG_USER: AtomicUsize = AtomicUsize::new(0);
static LOG_MAX_LEVEL: AtomicI32 = AtomicI32::new(3);

struct CallbackLogger;

static CALLBACK_LOGGER: CallbackLogger = CallbackLogger;

fn level_to_code(level: log::Level) -> i32 {
    match level {
        log::Level::Error => 1,
        log::Level::Warn => 2,
        log::Level::Info => 3,
        log::Level::Debug => 4,
        log::Level::Trace => 5,
    }
}

fn code_to_level_filter(code: i32) -> log::LevelFilter {
    match code {
        i32::MIN..=0 => log::LevelFilter::Off,
        1 => log::LevelFilter::Error,
        2 => log::LevelFilter::Warn,
        3 => log::LevelFilter::Info,
        4 => log::LevelFilter::Debug,
        _ => log::LevelFilter::Trace,
    }
}

impl log::Log for CallbackLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        let max = LOG_MAX_LEVEL.load(Ordering::Relaxed);
        max > 0 && level_to_code(metadata.level()) <= max
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let cb_ptr = LOG_CB.load(Ordering::Acquire);
        if cb_ptr.is_null() {
            return;
        }
        let user = LOG_USER.load(Ordering::Acquire) as *mut c_void;
        // SAFETY: `cb_ptr` was stored from a valid `LogCallback` fn pointer via `aether_set_log_cb` and checked non-null.
        let cb: LogCallback = unsafe { std::mem::transmute(cb_ptr) };
        let Ok(target) = CString::new(record.target().replace('\0', " ")) else {
            return;
        };
        let cleaned = sanitize_callback_log(&record.args().to_string());
        let Ok(msg) = CString::new(cleaned.replace('\0', " ")) else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            cb(user, level_to_code(record.level()), target.as_ptr(), msg.as_ptr());
        }));
    }

    fn flush(&self) {}
}

/// Sanitizes control/CR/LF bytes and scrubs credentials before forwarding logs across FFI.
fn sanitize_callback_log(raw: &str) -> String {
    let mut sanitized = String::with_capacity(raw.len().min(16 * 1024));
    for ch in raw.chars() {
        match ch {
            '\n' => sanitized.push_str("\\n"),
            '\r' => sanitized.push_str("\\r"),
            '\t' => sanitized.push(' '),
            c if c.is_control() => sanitized.push(' '),
            c => sanitized.push(c),
        }
        if sanitized.len() >= 16 * 1024 {
            break;
        }
    }
    let mut out = String::with_capacity(sanitized.len());
    let mut i = 0;
    let bytes = sanitized.as_bytes();
    while i < bytes.len() {
        let rest = &sanitized[i..];
        let matched = [
            "authorization: ",
            "proxy-authorization: ",
            "bearer ",
            "access_token=",
            "private_key=",
            "secret_key=",
            "api_token=",
            "proxy_auth=",
        ]
        .iter()
        .find(|&&p| {
            rest.len() >= p.len()
                && rest.is_char_boundary(p.len())
                && rest[..p.len()].eq_ignore_ascii_case(p)
        })
        .copied();
        if let Some(prefix) = matched {
            let mut consumed = prefix.len();
            out.push_str(&rest[..consumed]);
            let mut after = &rest[consumed..];
            if prefix.ends_with(": ") {
                for scheme in ["bearer ", "basic ", "token "] {
                    if after.len() >= scheme.len()
                        && after.is_char_boundary(scheme.len())
                        && after[..scheme.len()].eq_ignore_ascii_case(scheme)
                    {
                        out.push_str(&after[..scheme.len()]);
                        after = &after[scheme.len()..];
                        consumed += scheme.len();
                        break;
                    }
                }
            }
            let val_len = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | '\\')
                })
                .unwrap_or(after.len());
            if val_len > 0 {
                out.push_str("[REDACTED]");
                i += consumed + val_len;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

type Reply = std::result::Result<Value, String>;

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            let threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2);
            builder.worker_threads(threads);
            builder.enable_all().build().ok()
        })
        .as_ref()
}

fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

const MAX_DONE_JOBS: usize = 128;

enum JobState {
    Running,
    Done(Value, Instant),
}

struct Job {
    cancel: api::Cancel,
    state: Arc<Mutex<JobState>>,
}

fn panic_message(payload: &(dyn Any + Send)) -> Option<String> {
    if let Some(s) = payload.downcast_ref::<&str>() {
        Some((*s).to_string())
    } else {
        payload.downcast_ref::<String>().cloned()
    }
}

fn panic_value(payload: &(dyn Any + Send)) -> Value {
    match panic_message(payload) {
        Some(detail) => json!({
            "ok": false,
            "error": "the core panicked",
            "panic_detail": detail
        }),
        None => error_value("the core panicked".to_string()),
    }
}

fn prune_finished_jobs(registry: &mut HashMap<u64, Job>) {
    let mut done: Vec<(u64, Instant)> = registry
        .iter()
        .filter_map(|(&id, job)| match *job.state.lock() {
            JobState::Done(_, finished_at) => Some((id, finished_at)),
            JobState::Running => None,
        })
        .collect();
    if done.len() <= MAX_DONE_JOBS {
        return;
    }
    done.sort_by_key(|&(id, at)| (at, id));
    let remove_count = done.len() - MAX_DONE_JOBS;
    for (id, _) in done.into_iter().take(remove_count) {
        registry.remove(&id);
    }
}

struct InstanceEntry {
    ctx: Arc<InstanceContext>,
    args: Vec<String>,
    running: Option<RunningInstance>,
}

struct RunningInstance {
    cancel: api::Cancel,
    abort: tokio::task::AbortHandle,
    finished: Arc<AtomicBool>,
}

fn instances() -> &'static Mutex<HashMap<u64, InstanceEntry>> {
    static INSTANCES: OnceLock<Mutex<HashMap<u64, InstanceEntry>>> = OnceLock::new();
    INSTANCES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn stop_running_instance(running: RunningInstance) {
    running.cancel.cancel();
    let deadline = Instant::now() + Duration::from_millis(450);
    while !running.finished.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !running.finished.load(Ordering::Acquire) {
        running.abort.abort();
    }
}

fn run_on_runtime<F, T>(fut: F) -> std::result::Result<T, String>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let rt = runtime().ok_or_else(|| "could not start the async runtime".to_string())?;
    if tokio::runtime::Handle::try_current().is_ok() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        rx.recv()
            .map_err(|_| "async operation cancelled before completion".to_string())
    } else {
        Ok(rt.block_on(fut))
    }
}

fn jobs() -> &'static Mutex<HashMap<u64, Job>> {
    static JOBS: OnceLock<Mutex<HashMap<u64, Job>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn identities() -> &'static Mutex<HashMap<u64, Arc<Identity>>> {
    static IDENTITIES: OnceLock<Mutex<HashMap<u64, Arc<Identity>>>> = OnceLock::new();
    IDENTITIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn sessions() -> &'static Mutex<HashMap<u64, Arc<tokio::sync::Mutex<zerotrust::EmailSignIn>>>> {
    static SESSIONS: OnceLock<
        Mutex<HashMap<u64, Arc<tokio::sync::Mutex<zerotrust::EmailSignIn>>>>,
    > = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn into_c_string(text: String) -> *mut c_char {
    match CString::new(text) {
        Ok(value) => value.into_raw(),
        Err(_) => CString::new("{\"ok\":false,\"error\":\"the reply held a null byte\"}")
            .expect("static reply")
            .into_raw(),
    }
}

fn ok_value(value: Value) -> Value {
    match value {
        Value::Object(mut fields) => {
            fields.insert("ok".to_string(), Value::Bool(true));
            Value::Object(fields)
        }
        other => json!({"ok": true, "result": other}),
    }
}

fn error_value(message: String) -> Value {
    json!({"ok": false, "error": message})
}

fn respond<F>(work: F) -> *mut c_char
where
    F: FnOnce() -> Reply,
{
    let value = match catch_unwind(AssertUnwindSafe(work)) {
        Ok(Ok(value)) => ok_value(value),
        Ok(Err(message)) => error_value(message),
        Err(payload) => panic_value(payload.as_ref()),
    };
    into_c_string(value.to_string())
}

unsafe fn read_str(raw: *const c_char) -> std::result::Result<String, String> {
    if raw.is_null() {
        return Err("a required argument was null".to_string());
    }
    // SAFETY: Caller guarantees `raw` is a valid NUL-terminated C string for the duration of the call.
    unsafe { CStr::from_ptr(raw) }
        .to_str()
        .map(|value| value.to_string())
        .map_err(|_| "an argument was not valid utf-8".to_string())
}

unsafe fn read_json<T: serde::de::DeserializeOwned>(
    raw: *const c_char,
) -> std::result::Result<T, String> {
    // SAFETY: Caller guarantees `raw` is a valid NUL-terminated C string for the duration of the call.
    let text = unsafe { read_str(raw) }?;
    serde_json::from_str(&text).map_err(|e| format!("the payload is not usable json: {e}"))
}

fn spawn_job<F, Fut>(work: F) -> Reply
where
    F: FnOnce(api::Cancel) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Reply> + Send,
{
    let runtime = runtime().ok_or_else(|| "could not start the async runtime".to_string())?;
    let cancel = api::Cancel::new();
    let state = Arc::new(Mutex::new(JobState::Running));
    let id = next_id();

    {
        let mut registry = jobs().lock();
        prune_finished_jobs(&mut registry);
        registry.insert(
            id,
            Job {
                cancel: cancel.clone(),
                state: state.clone(),
            },
        );
    }

    runtime.spawn(async move {
        let outcome = AssertUnwindSafe(work(cancel)).catch_unwind().await;
        let reply = match outcome {
            Ok(Ok(value)) => ok_value(value),
            Ok(Err(message)) => error_value(message),
            Err(payload) => panic_value(payload.as_ref()),
        };
        *state.lock() = JobState::Done(reply, Instant::now());
    });

    Ok(json!({"job": id}))
}

fn identity_of(id: u64) -> std::result::Result<Arc<Identity>, String> {
    identities()
        .lock()
        .get(&id)
        .cloned()
        .ok_or_else(|| format!("there is no identity {id}"))
}

fn session_of(
    id: u64,
) -> std::result::Result<Arc<tokio::sync::Mutex<zerotrust::EmailSignIn>>, String> {
    sessions()
        .lock()
        .get(&id)
        .cloned()
        .ok_or_else(|| format!("there is no sign-in session {id}"))
}

fn keep_identity(identity: Identity) -> Value {
    let summary = api::IdentitySummary::of(&identity);
    let id = next_id();
    identities().lock().insert(id, Arc::new(identity));
    json!({"identity": id, "summary": summary})
}

fn describe(error: crate::error::AetherError) -> String {
    error.to_string()
}

/// The ECH key of a job whose payload asks for ECH (`want`) on `transport`: none for WireGuard,
/// which has no TLS handshake to hide a name in; for MASQUE, the key the lookup finds, or the
/// error that ends the job before any handshake, which would send the server name in the clear.
async fn job_ech(
    want: bool,
    transport: api::Transport,
) -> std::result::Result<Option<Vec<u8>>, String> {
    if want && transport == api::Transport::Masque {
        api::fetch_ech_config().await.map(Some).map_err(describe)
    } else {
        Ok(None)
    }
}

#[derive(serde::Deserialize)]
struct TeamPayload {
    team: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

impl TeamPayload {
    fn credentials(&self) -> std::result::Result<api::TeamCredentials, String> {
        let mut credentials = api::TeamCredentials::new(&self.team).map_err(describe)?;
        credentials.client_id = self.client_id.clone();
        credentials.client_secret = self.client_secret.clone();
        credentials.token = self.token.clone();
        credentials.email = self.email.clone();
        Ok(credentials)
    }
}

#[derive(serde::Deserialize)]
struct OpenPayload {
    path: String,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    #[serde(default)]
    team: Option<TeamPayload>,
}

#[derive(serde::Deserialize)]
struct ScanPayload {
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    ports: Option<Vec<u16>>,
    #[serde(default)]
    excluded: Option<Vec<String>>,
    #[serde(default)]
    ech: Option<bool>,
}

#[derive(serde::Deserialize)]
struct TunnelPayload {
    peer: String,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    socks: Option<String>,
    #[serde(default)]
    http: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    keepalive: Option<u16>,
    #[serde(default)]
    ech: Option<bool>,
}

fn transport_of(raw: &Option<String>) -> api::Transport {
    match raw {
        Some(value) => api::Transport::parse(value),
        None => api::Transport::Masque,
    }
}

fn socket_of(raw: &str, label: &str) -> std::result::Result<SocketAddr, String> {
    raw.trim()
        .parse()
        .map_err(|_| format!("{label} '{raw}' is not an address:port"))
}

#[no_mangle]
pub extern "C" fn aether_version() -> *mut c_char {
    respond(|| Ok(json!({"version": env!("CARGO_PKG_VERSION")})))
}

/// Releases a NUL-terminated UTF-8 string previously returned by an `aether_*` FFI function.
///
/// # Safety
/// `raw` must be either null or a pointer previously returned by this library that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn aether_string_free(raw: *mut c_char) {
    if raw.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `raw` came from `CString::into_raw` in this library and is freed at most once.
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(CString::from_raw(raw));
    }));
}

#[no_mangle]
pub extern "C" fn aether_job_poll(id: u64) -> *mut c_char {
    respond(|| {
        let registry = jobs().lock();
        let job = registry
            .get(&id)
            .ok_or_else(|| format!("there is no job {id}"))?;
        let state = job.state.lock();
        match &*state {
            JobState::Running => Ok(json!({"state": "running"})),
            JobState::Done(result, _) => Ok(json!({"state": "done", "result": result})),
        }
    })
}

#[no_mangle]
pub extern "C" fn aether_job_cancel(id: u64) -> *mut c_char {
    respond(|| {
        let registry = jobs().lock();
        let job = registry
            .get(&id)
            .ok_or_else(|| format!("there is no job {id}"))?;
        job.cancel.cancel();
        Ok(json!({"cancelled": id}))
    })
}

#[no_mangle]
pub extern "C" fn aether_job_free(id: u64) -> *mut c_char {
    respond(|| {
        let removed = jobs().lock().remove(&id);
        match removed {
            Some(job) => {
                job.cancel.cancel();
                Ok(json!({"freed": id}))
            }
            None => Ok(json!({"freed": Value::Null})),
        }
    })
}

/// Opens or provisions a WARP/MASQUE identity asynchronously.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_identity_open(payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let payload: OpenPayload = unsafe { read_json(payload) }?;
        let transport = transport_of(&payload.transport);

        let mut request = api::ProvisionRequest::for_transport(transport);
        if let Some(model) = payload.model {
            request.model = model;
        }
        if let Some(locale) = payload.locale {
            request.locale = locale;
        }

        let team = match &payload.team {
            Some(team) => Some(team.credentials()?),
            None => None,
        };
        let team_name = team.as_ref().map(|team| team.team.clone());
        request.team = team;

        let path = api::identity_path(&payload.path, transport, team_name.as_deref());

        spawn_job(move |_| async move {
            let identity = api::open_identity(&path, &request)
                .await
                .map_err(describe)?;
            let mut reply = keep_identity(identity);
            if let Value::Object(fields) = &mut reply {
                fields.insert("path".to_string(), Value::String(path.clone()));
                fields.insert(
                    "lastconn_path".to_string(),
                    Value::String(api::lastconn_path(&path)),
                );
            }
            Ok(reply)
        })
    })
}

#[no_mangle]
pub extern "C" fn aether_identity_summary(id: u64) -> *mut c_char {
    respond(|| {
        let identity = identity_of(id)?;
        Ok(json!({"summary": api::IdentitySummary::of(&identity)}))
    })
}

#[no_mangle]
pub extern "C" fn aether_identity_free(id: u64) -> *mut c_char {
    respond(|| {
        identities().lock().remove(&id);
        Ok(json!({"freed": id}))
    })
}

/// Starts an asynchronous endpoint scan using an open identity handle.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_scan_start(identity: u64, payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let payload: ScanPayload = unsafe { read_json(payload) }?;
        let identity = identity_of(identity)?;
        let transport = transport_of(&payload.transport);

        let mut request = api::ScanRequest::for_transport(transport);
        if let Some(profile) = &payload.profile {
            request = request.with_profile(profile);
        }
        if let Some(mode) = &payload.mode {
            request.mode = mode.clone();
        }
        if let Some(ip) = &payload.ip {
            request.ip = crate::prober::IpScan::parse(ip);
        }
        if let Some(ports) = payload.ports {
            if !ports.is_empty() {
                request.ports = ports;
            }
        }
        if let Some(excluded) = payload.excluded {
            for raw in excluded {
                if let Ok(address) = raw.trim().parse::<SocketAddr>() {
                    request.excluded.insert(address);
                }
            }
        }

        let want_ech = payload.ech.unwrap_or(false);

        spawn_job(move |cancel| async move {
            let mut request = request;
            request.ech_config_list = job_ech(want_ech, request.transport).await?;
            let endpoint = api::scan(&identity, &request, &cancel)
                .await
                .map_err(describe)?;
            Ok(json!({"endpoint": endpoint}))
        })
    })
}

fn tunnel_spec_of(payload: &TunnelPayload) -> std::result::Result<api::TunnelSpec, String> {
    let transport = transport_of(&payload.transport);
    let mut spec = api::TunnelSpec::for_transport(transport);

    if let Some(profile) = &payload.profile {
        spec = spec.with_profile(profile);
    }
    if let Some(socks) = &payload.socks {
        spec.socks = socket_of(socks, "the socks address")?;
    }
    if let Some(http) = &payload.http {
        spec.http = Some(socket_of(http, "the http proxy address")?);
    }
    if let Some(keepalive) = payload.keepalive {
        spec.keepalive = keepalive;
    }
    Ok(spec)
}

/// Starts asynchronous verification of a candidate peer endpoint.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_verify_start(identity: u64, payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let payload: TunnelPayload = unsafe { read_json(payload) }?;
        let identity = identity_of(identity)?;
        let peer = socket_of(&payload.peer, "the peer address")?;
        let spec = tunnel_spec_of(&payload)?;
        let want_ech = payload.ech.unwrap_or(false);

        spawn_job(move |cancel| async move {
            let mut spec = spec;
            spec.ech = job_ech(want_ech, spec.transport).await?;
            let reachable = api::verify_endpoint(&identity, peer, &spec, &cancel)
                .await
                .map_err(describe)?;
            Ok(json!({"reachable": reachable}))
        })
    })
}

/// Starts an asynchronous tunnel session using a legacy v1 identity handle.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_tunnel_start(identity: u64, payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let payload: TunnelPayload = unsafe { read_json(payload) }?;
        let identity = identity_of(identity)?;
        let peer = socket_of(&payload.peer, "the peer address")?;
        let spec = tunnel_spec_of(&payload)?;
        let want_ech = payload.ech.unwrap_or(false);

        spawn_job(move |cancel| async move {
            let mut spec = spec;
            spec.ech = job_ech(want_ech, spec.transport).await?;

            match api::connect(&identity, peer, &spec, &cancel).await {
                Ok(()) => Ok(json!({"state": "closed"})),
                Err(crate::error::AetherError::Cancelled) => Ok(json!({"state": "stopped"})),
                Err(e) => Err(describe(e)),
            }
        })
    })
}

/// Starts the legacy full CLI pipeline asynchronously from a JSON string array of arguments.
///
/// # Safety
/// `arguments` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_core_start(arguments: *const c_char) -> *mut c_char {
    respond(|| {
        let arguments: Vec<String> = if arguments.is_null() {
            Vec::new()
        } else {
            // SAFETY: `arguments` was checked non-null and caller guarantees a valid NUL-terminated C string.
            let text = unsafe { read_str(arguments) }?;
            match text.trim().is_empty() {
                true => Vec::new(),
                false => serde_json::from_str(&text).map_err(|e| {
                    format!("the argument list is not a json array of strings: {e}")
                })?,
            }
        };

        spawn_job(move |cancel| async move {
            let attempt = crate::run_with(arguments);
            tokio::select! {
                biased;
                _ = cancel.wait() => Ok(json!({"state": "stopped"})),
                outcome = attempt => match outcome {
                    Ok(()) => Ok(json!({"state": "closed"})),
                    Err(e) => Err(describe(e)),
                },
            }
        })
    })
}

/// Performs Zero Trust team sign-in asynchronously.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_team_sign_in(payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let payload: TeamPayload = unsafe { read_json(payload) }?;
        let credentials = payload.credentials()?;

        spawn_job(move |_| async move {
            let token = api::team_sign_in(&credentials).await.map_err(describe)?;
            Ok(json!({"token": token}))
        })
    })
}

/// Requests a Zero Trust email one-time code asynchronously.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_team_code_request(payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let payload: TeamPayload = unsafe { read_json(payload) }?;
        let email = payload
            .email
            .clone()
            .ok_or_else(|| "an email address is needed to request a login code".to_string())?;
        let credentials = payload.credentials()?;

        spawn_job(move |_| async move {
            let session = api::team_email_code_request(&credentials, &email)
                .await
                .map_err(describe)?;
            let email = session.email().to_string();
            let id = next_id();
            sessions()
                .lock()
                .insert(id, Arc::new(tokio::sync::Mutex::new(session)));
            Ok(json!({"session": id, "email": email}))
        })
    })
}

#[no_mangle]
pub extern "C" fn aether_team_code_resend(session: u64) -> *mut c_char {
    respond(|| {
        let session = session_of(session)?;

        spawn_job(move |_| async move {
            let mut guard = session.lock().await;
            api::team_email_code_resend(&mut guard)
                .await
                .map_err(describe)?;
            Ok(json!({"sent": true}))
        })
    })
}

/// Submits a Zero Trust email verification code for an active session.
///
/// # Safety
/// `code` must be null or a valid NUL-terminated UTF-8 C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_team_code_submit(session: u64, code: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `code` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let code = unsafe { read_str(code) }?;
        let session = session_of(session)?;

        spawn_job(move |_| async move {
            let guard = session.lock().await;
            let token = api::team_email_code_submit(&guard, &code)
                .await
                .map_err(describe)?;
            match token {
                Some(token) => Ok(json!({"signed_in": true, "token": token})),
                None => Ok(json!({"signed_in": false})),
            }
        })
    })
}

#[no_mangle]
pub extern "C" fn aether_team_session_free(id: u64) -> *mut c_char {
    respond(|| {
        sessions().lock().remove(&id);
        Ok(json!({"freed": id}))
    })
}

/// Stores a Zero Trust enrolment token in the active process environment.
///
/// # Safety
/// `token` must be null or a valid NUL-terminated UTF-8 C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_team_token_set(token: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `token` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let token = unsafe { read_str(token) }?;
        run_on_runtime(async move { api::team_use_token(&token).await.map_err(describe) })??;
        Ok(json!({"stored": true}))
    })
}

#[no_mangle]
pub extern "C" fn aether_team_token_clear() -> *mut c_char {
    respond(|| {
        run_on_runtime(async move {
            api::team_forget_token().await;
        })?;
        Ok(json!({"cleared": true}))
    })
}

#[no_mangle]
pub extern "C" fn aether_stats_snapshot() -> *mut c_char {
    respond(|| Ok(crate::context::snapshot().to_json()))
}

/// Applies a TOML/JSON profile string to the active settings store.
///
/// # Safety
/// `payload` must be null or a valid NUL-terminated UTF-8 C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_profile_apply(payload: *const c_char) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `payload` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let raw = unsafe { read_str(payload) }?;
        let applied = crate::context::apply_profile_str(&raw, true).map_err(describe)?;
        Ok(json!({"applied": applied}))
    })
}

#[no_mangle]
pub extern "C" fn aether_reload() -> *mut c_char {
    respond(|| {
        let reloads = crate::context::reload().map_err(describe)?;
        Ok(json!({"reloads": reloads}))
    })
}

#[no_mangle]
pub extern "C" fn aether_set_log_cb(
    cb: Option<LogCallback>,
    user_data: *mut c_void,
    max_level: i32,
) -> *mut c_char {
    respond(|| {
        LOG_USER.store(user_data as usize, Ordering::Release);
        LOG_MAX_LEVEL.store(max_level, Ordering::Release);
        let ptr = match cb {
            Some(f) => f as *mut (),
            None => std::ptr::null_mut(),
        };
        LOG_CB.store(ptr, Ordering::Release);
        let installed = log::set_logger(&CALLBACK_LOGGER).is_ok();
        log::set_max_level(code_to_level_filter(max_level));
        Ok(json!({
            "registered": cb.is_some(),
            "logger_installed": installed,
            "max_level": max_level
        }))
    })
}

#[no_mangle]
pub extern "C" fn aether_schema_version() -> u32 {
    crate::schema::SCHEMA_VERSION
}

/// Validates a canonical `AetherConfig` v2 JSON payload without mutating runtime state.
///
/// # Safety
/// `config_json` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_config_validate(config_json: *const c_char) -> *mut c_char {
    respond(|| {
        let raw = if config_json.is_null() {
            String::new()
        } else {
            // SAFETY: `config_json` was checked non-null and caller guarantees a valid NUL-terminated C string.
            unsafe { read_str(config_json) }?
        };
        let cfg = crate::schema::AetherConfig::parse_json(&raw).map_err(describe)?;
        let issues = cfg.validate();
        Ok(json!({
            "valid": issues.is_empty(),
            "schema_version": crate::schema::SCHEMA_VERSION,
            "issues": issues,
        }))
    })
}

/// Creates a new isolated SDK v2 `InstanceContext` handle from canonical `AetherConfig` JSON.
///
/// # Safety
/// `config_json` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_instance_new(config_json: *const c_char) -> *mut c_char {
    respond(|| {
        let raw = if config_json.is_null() {
            String::new()
        } else {
            // SAFETY: `config_json` was checked non-null and caller guarantees a valid NUL-terminated C string.
            unsafe { read_str(config_json) }?
        };
        let cfg = crate::schema::AetherConfig::parse_json(&raw).map_err(describe)?;
        let issues = cfg.validate();
        if !issues.is_empty() {
            let msg = issues
                .iter()
                .map(|i| format!("{}: {}", i.field, i.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!("invalid instance config: {msg}"));
        }
        let ctx = Arc::new(InstanceContext::new());
        let applied = cfg.apply_to_context(&ctx);
        let id = next_id();
        instances().lock().insert(
            id,
            InstanceEntry {
                ctx,
                args: cfg.args,
                running: None,
            },
        );
        Ok(json!({
            "instance": id,
            "schema_version": crate::schema::SCHEMA_VERSION,
            "applied_settings": applied,
        }))
    })
}

/// Merges a partial `AetherConfig` JSON update into an existing isolated instance handle.
///
/// # Safety
/// `partial_json` must be null or a valid NUL-terminated UTF-8 JSON C string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_instance_update_config(
    id: u64,
    partial_json: *const c_char,
) -> *mut c_char {
    respond(|| {
        // SAFETY: Caller guarantees `partial_json` is null or a valid NUL-terminated C string per FFI `# Safety`.
        let raw = unsafe { read_str(partial_json) }?;
        let cfg = crate::schema::AetherConfig::parse_json(&raw).map_err(describe)?;
        for key in cfg.extra.keys() {
            if !crate::context::is_allowed_extra_key(key) {
                return Err(format!(
                    "disallowed extra key {key:?}: only allowlisted safe tuning keys are permitted"
                ));
            }
        }
        let issues = cfg.validate();
        if !issues.is_empty() {
            let msg = issues
                .iter()
                .map(|i| format!("{}: {}", i.field, i.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!("invalid partial config: {msg}"));
        }
        let ctx = {
            let reg = instances().lock();
            let entry = reg
                .get(&id)
                .ok_or_else(|| format!("there is no instance {id}"))?;
            Arc::clone(&entry.ctx)
        };
        let mut applied = 0usize;
        for (k, v) in cfg.to_env_pairs() {
            if crate::context::RELOAD_PROTECTED_KEYS.contains(&k.as_str()) {
                continue;
            }
            ctx.settings.set(&k, &v);
            applied += 1;
        }
        let ctx_reload = Arc::clone(&ctx);
        let reloads = run_on_runtime(async move {
            crate::context::scope(ctx_reload, async { crate::context::reload().map_err(describe) })
                .await
        })??;
        ctx.emit(
            "config_updated",
            json!({ "applied": applied, "reloads": reloads }),
        );
        Ok(json!({
            "instance": id,
            "applied": applied,
            "reloads": reloads,
        }))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_set_protect_fd_cb(
    id: u64,
    cb: Option<ProtectFdWithContextCallback>,
    user_data: *mut c_void,
) -> *mut c_char {
    respond(|| {
        let reg = instances().lock();
        let entry = reg
            .get(&id)
            .ok_or_else(|| format!("there is no instance {id}"))?;
        entry.ctx.egress.set_protect_ctx(cb, user_data);
        Ok(json!({"instance": id, "registered": cb.is_some()}))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_set_event_cb(
    id: u64,
    cb: Option<EventCallback>,
    user_data: *mut c_void,
) -> *mut c_char {
    respond(|| {
        let reg = instances().lock();
        let entry = reg
            .get(&id)
            .ok_or_else(|| format!("there is no instance {id}"))?;
        entry.ctx.set_event_callback(cb, user_data);
        Ok(json!({"instance": id, "registered": cb.is_some()}))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_start(id: u64) -> *mut c_char {
    respond(|| {
        let rt = runtime().ok_or_else(|| "could not start the async runtime".to_string())?;
        let ctx = {
            let mut reg = instances().lock();
            let entry = reg
                .get_mut(&id)
                .ok_or_else(|| format!("there is no instance {id}"))?;
            if let Some(running) = entry.running.as_ref() {
                if !running.finished.load(Ordering::Acquire) {
                    return Err(format!("instance {id} is already running"));
                }
            }
            let ctx = Arc::clone(&entry.ctx);
            let args = entry.args.clone();
            let cancel = api::Cancel::new();
            let cancel_task = cancel.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let finished_task = Arc::clone(&finished);
            let ctx_task = Arc::clone(&ctx);

            let handle = rt.spawn(crate::context::scope(Arc::clone(&ctx_task), async move {
                let outcome = AssertUnwindSafe(async {
                    tokio::select! {
                        biased;
                        _ = cancel_task.wait() => Ok(()),
                        res = crate::run_with(args) => res,
                    }
                })
                .catch_unwind()
                .await;

                match outcome {
                    Ok(Ok(())) => ctx_task.set_state("stopped"),
                    Ok(Err(e)) => {
                        ctx_task.emit("error", json!({ "message": describe(e) }));
                        ctx_task.set_state("stopped");
                    }
                    Err(payload) => {
                        ctx_task.emit("error", panic_value(payload.as_ref()));
                        ctx_task.set_state("stopped");
                    }
                }
                finished_task.store(true, Ordering::Release);
            }));

            entry.running = Some(RunningInstance {
                cancel,
                abort: handle.abort_handle(),
                finished,
            });
            ctx
        };
        // Emit state transition outside `instances().lock()` so re-entrant C callbacks cannot deadlock.
        ctx.set_state("starting");
        Ok(json!({"instance": id, "state": "starting"}))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_stop(id: u64) -> *mut c_char {
    respond(|| {
        let running = {
            let mut reg = instances().lock();
            let entry = reg
                .get_mut(&id)
                .ok_or_else(|| format!("there is no instance {id}"))?;
            entry.running.take()
        };
        if let Some(running) = running {
            stop_running_instance(running);
        }
        Ok(json!({"instance": id, "state": "stopped"}))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_stats(id: u64) -> *mut c_char {
    respond(|| {
        let ctx = {
            let reg = instances().lock();
            let entry = reg
                .get(&id)
                .ok_or_else(|| format!("there is no instance {id}"))?;
            Arc::clone(&entry.ctx)
        };
        Ok(crate::context::snapshot_for(&ctx).to_json())
    })
}

/// Notifies an isolated instance that the OS network or system DNS resolvers changed.
///
/// # Safety
/// `dns_csv` must be null or a valid NUL-terminated UTF-8 comma-separated IP string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn aether_instance_notify_network_changed(
    id: u64,
    dns_csv: *const c_char,
) -> *mut c_char {
    respond(|| {
        let dns = if dns_csv.is_null() {
            None
        } else {
            // SAFETY: `dns_csv` was checked non-null and caller guarantees a valid NUL-terminated C string.
            let raw = unsafe { read_str(dns_csv) }?;
            let parsed: Vec<IpAddr> = raw
                .split([',', ';', ' ', '\n', '\r', '\t'])
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
                .collect();
            Some(parsed)
        };
        let ctx = {
            let reg = instances().lock();
            let entry = reg
                .get(&id)
                .ok_or_else(|| format!("there is no instance {id}"))?;
            Arc::clone(&entry.ctx)
        };
        let gen = ctx.notify_network_changed(dns);
        Ok(json!({"instance": id, "generation": gen}))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_notify_power_state(id: u64, is_idle: i32) -> *mut c_char {
    respond(|| {
        let ctx = {
            let reg = instances().lock();
            let entry = reg
                .get(&id)
                .ok_or_else(|| format!("there is no instance {id}"))?;
            Arc::clone(&entry.ctx)
        };
        let idle = is_idle != 0;
        ctx.notify_power_state(idle);
        Ok(json!({"instance": id, "idle": idle}))
    })
}

#[no_mangle]
pub extern "C" fn aether_instance_free(id: u64) -> *mut c_char {
    respond(|| {
        let removed = instances().lock().remove(&id);
        if let Some(entry) = removed {
            if let Some(running) = entry.running {
                stop_running_instance(running);
            }
            entry.ctx.set_event_callback(None, std::ptr::null_mut());
            entry.ctx.egress.set_protect_ctx(None, std::ptr::null_mut());
            Ok(json!({"freed": id}))
        } else {
            Ok(json!({"freed": Value::Null}))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(raw: *mut c_char) -> Value {
        assert!(!raw.is_null(), "the reply pointer must not be null");
        // SAFETY: Test helper asserts `raw` is non-null and returned by an `aether_*` FFI export.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("utf-8 reply")
            .to_string();
        // SAFETY: Test frees either null or a pointer returned by an `aether_*` export once.
        unsafe { aether_string_free(raw) };
        serde_json::from_str(&text).expect("the reply must be json")
    }

    fn text_of(value: &str) -> CString {
        CString::new(value).expect("no null bytes")
    }

    #[test]
    fn the_version_comes_back_as_json() {
        let reply = take(aether_version());
        assert_eq!(reply["ok"], json!(true));
        assert_eq!(reply["version"], json!(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn freeing_a_null_string_is_harmless() {
        // SAFETY: Test frees either null or a pointer returned by an `aether_*` export once.
        unsafe { aether_string_free(std::ptr::null_mut()) };
    }

    #[test]
    fn a_null_payload_is_reported_instead_of_crashing() {
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_identity_open(std::ptr::null()) });
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("null"));
    }

    #[test]
    fn a_payload_that_is_not_json_is_reported() {
        let payload = text_of("not json at all");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_identity_open(payload.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("usable json"));
    }

    #[test]
    fn an_unknown_identity_is_reported() {
        let reply = take(aether_identity_summary(999_999));
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"]
            .as_str()
            .unwrap()
            .contains("no identity 999999"));
    }

    #[test]
    fn an_unknown_job_is_reported() {
        let reply = take(aether_job_poll(999_999));
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("no job 999999"));
    }

    #[test]
    fn freeing_a_job_that_was_never_there_is_not_an_error() {
        let reply = take(aether_job_free(999_999));
        assert_eq!(reply["ok"], json!(true));
        assert_eq!(reply["freed"], Value::Null);
    }

    #[test]
    fn a_bad_team_name_is_rejected_before_any_request_is_made() {
        let payload = text_of("{\"team\":\"bad name!\"}");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_team_sign_in(payload.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("not a usable"));
    }

    #[test]
    fn requesting_a_code_without_an_email_is_rejected() {
        let payload = text_of("{\"team\":\"acme\"}");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_team_code_request(payload.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("email"));
    }

    #[test]
    fn a_token_that_is_not_a_jwt_is_refused() {
        let token = text_of("not-a-jwt");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_team_token_set(token.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("jwt"));
    }

    #[test]
    fn a_job_runs_to_completion_and_can_be_polled() {
        let started = respond(|| spawn_job(|_| async { Ok(json!({"done": true})) }));
        let started = take(started);
        assert_eq!(started["ok"], json!(true));
        let id = started["job"].as_u64().expect("a job id");

        let mut result = Value::Null;
        for _ in 0..600 {
            let polled = take(aether_job_poll(id));
            if polled["state"] == json!("done") {
                result = polled["result"].clone();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(result["ok"], json!(true));
        assert_eq!(result["done"], json!(true));
        take(aether_job_free(id));
    }

    #[test]
    fn a_job_that_panics_is_reported_instead_of_hanging() {
        let started = take(respond(|| {
            spawn_job(|_| async { panic!("the job blew up") })
        }));
        let id = started["job"].as_u64().expect("a job id");

        let mut result = Value::Null;
        for _ in 0..600 {
            let polled = take(aether_job_poll(id));
            if polled["state"] == json!("done") {
                result = polled["result"].clone();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(result["ok"], json!(false));
        assert_eq!(result["error"], json!("the core panicked"));
        assert_eq!(result["panic_detail"], json!("the job blew up"));
        take(aether_job_free(id));
    }

    #[tokio::test]
    async fn stats_snapshot_and_profile_apply_return_structured_json() {
        let _guard = crate::tls::hold_options().await;
        let stats = take(aether_stats_snapshot());
        assert_eq!(stats["ok"], json!(true));
        assert!(stats["version"].is_string());
        assert!(stats["bytes_up"].is_u64());
        assert!(stats["bytes_down"].is_u64());

        let profile = text_of("{\"extra\":{\"AETHER_PERF_PROFILE\":\"high-throughput\"}}");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let applied = take(unsafe { aether_profile_apply(profile.as_ptr()) });
        assert_eq!(applied["ok"], json!(true));
        assert_eq!(applied["applied"], json!(1));
        assert_eq!(
            crate::settings::var("AETHER_PERF_PROFILE").as_deref(),
            Ok("high-throughput")
        );
        crate::settings::remove("AETHER_PERF_PROFILE");

        // Dangerous keys outside ALLOWED_EXTRA_KEYS must be rejected at the FFI boundary too.
        let dangerous = text_of("{\"extra\":{\"AETHER_PSIPHON_BIN\":\"\\\\\\\\evil\\\\p.exe\"}}");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let rejected = take(unsafe { aether_profile_apply(dangerous.as_ptr()) });
        assert_eq!(rejected["ok"], json!(false));
        assert!(crate::settings::var("AETHER_PSIPHON_BIN").is_err());
    }

    #[test]
    fn a_cancelled_job_reports_that_it_was_cancelled() {
        let started = take(respond(|| {
            spawn_job(|cancel| async move {
                cancel.wait().await;
                Err("cancelled".to_string())
            })
        }));
        let id = started["job"].as_u64().expect("a job id");

        take(aether_job_cancel(id));

        let mut result = Value::Null;
        for _ in 0..600 {
            let polled = take(aether_job_poll(id));
            if polled["state"] == json!("done") {
                result = polled["result"].clone();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(result["ok"], json!(false));
        assert_eq!(result["error"], json!("cancelled"));
        take(aether_job_free(id));
    }

    #[test]
    fn the_core_refuses_an_argument_list_that_is_not_a_json_array() {
        let payload = text_of("--socks 127.0.0.1:1819");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_core_start(payload.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("json array"));
    }

    #[test]
    fn an_unparsable_socks_address_is_reported() {
        let payload = text_of("{\"peer\":\"1.2.3.4:443\",\"socks\":\"not-an-address\"}");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_tunnel_start(1, payload.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
    }

    #[test]
    fn an_unparsable_peer_is_reported() {
        let payload = text_of("{\"peer\":\"nonsense\"}");
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let reply = take(unsafe { aether_verify_start(1, payload.as_ptr()) });
        assert_eq!(reply["ok"], json!(false));
    }

    /// The result of the job `started` names, once it is done, within `wait`.
    fn finished(started: Value, wait: std::time::Duration) -> Value {
        assert_eq!(started["ok"], json!(true), "{started}");
        let id = started["job"].as_u64().expect("a job id");
        let deadline = std::time::Instant::now() + wait;
        while std::time::Instant::now() < deadline {
            let polled = take(aether_job_poll(id));
            if polled["state"] == json!("done") {
                take(aether_job_free(id));
                return polled["result"].clone();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("job {id} was not done within {wait:?}");
    }

    #[test]
    fn a_job_that_asks_for_ech_does_not_start_without_a_key_it_can_offer() {
        // The lookup would go through AETHER_UPSTREAM, and a check through the TLS options.
        let runtime = runtime().expect("the runtime");
        let _setting = runtime.block_on(crate::upstream::hold_setting());
        let _options = runtime.block_on(crate::tls::hold_options());
        // The one test that names the resolver of the ECH lookup: an address that turns the
        // connection down, so that the lookup fails.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        let resolver = closed.local_addr().expect("its address");
        drop(closed);
        crate::settings::set("AETHER_ECH_DNS", format!("tcp://{resolver}"));

        // WireGuard has no TLS handshake to hide a name in, and a job that does not ask for
        // ECH looks no key up.
        assert_eq!(
            runtime.block_on(job_ech(true, api::Transport::WireGuard)),
            Ok(None)
        );
        assert_eq!(
            runtime.block_on(job_ech(false, api::Transport::Masque)),
            Ok(None)
        );

        let identity = keep_identity(crate::account::handshake_identity())["identity"]
            .as_u64()
            .expect("an identity id");
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("a peer");
        let payload = text_of(&format!(
            "{{\"peer\":\"{}\",\"socks\":\"127.0.0.1:0\",\"ech\":true}}",
            peer.local_addr().expect("its address")
        ));
        // SAFETY: Test passes a valid NUL-terminated `CString` pointer to `aether_verify_start`.
        let verify = take(unsafe { aether_verify_start(identity, payload.as_ptr()) });
        // SAFETY: Test passes a valid NUL-terminated `CString` pointer to `aether_tunnel_start`.
        let tunnel = take(unsafe { aether_tunnel_start(identity, payload.as_ptr()) });
        for started in [verify, tunnel] {
            let result = finished(started, std::time::Duration::from_secs(30));
            assert_eq!(result["ok"], json!(false), "{result}");
            let error = result["error"].as_str().expect("an error");
            assert!(error.contains(crate::tls::NO_ECH_KEY), "{error}");
        }
        crate::settings::remove("AETHER_ECH_DNS");
        identities().lock().remove(&identity);

        // Neither job sent the peer anything.
        peer.set_nonblocking(true).expect("non-blocking");
        let mut packet = [0u8; 2048];
        assert!(peer.recv_from(&mut packet).is_err());
    }

    #[test]
    fn prune_finished_jobs_caps_done_entries_and_keeps_running() {
        let mut registry = HashMap::new();
        let base = Instant::now();
        for id in 1..=130u64 {
            registry.insert(
                id,
                Job {
                    cancel: crate::api::Cancel::new(),
                    state: Arc::new(Mutex::new(JobState::Done(
                        json!({"ok": true}),
                        base + std::time::Duration::from_millis(id),
                    ))),
                },
            );
        }
        for id in 201..=202u64 {
            registry.insert(
                id,
                Job {
                    cancel: crate::api::Cancel::new(),
                    state: Arc::new(Mutex::new(JobState::Running)),
                },
            );
        }
        prune_finished_jobs(&mut registry);
        assert_eq!(registry.len(), MAX_DONE_JOBS + 2);
        assert!(!registry.contains_key(&1));
        assert!(!registry.contains_key(&2));
        assert!(registry.contains_key(&3));
        assert!(registry.contains_key(&130));
        assert!(registry.contains_key(&201));
        assert!(registry.contains_key(&202));
    }

    #[test]
    fn respond_includes_string_panic_detail_and_omits_non_string_payload() {
        let with_detail = take(respond(|| -> std::result::Result<Value, String> {
            panic!("sync boom");
        }));
        assert_eq!(with_detail["ok"], json!(false));
        assert_eq!(with_detail["panic_detail"], json!("sync boom"));

        let without_detail = take(respond(|| -> std::result::Result<Value, String> {
            std::panic::panic_any(42u32);
        }));
        assert_eq!(without_detail["ok"], json!(false));
        assert!(without_detail.get("panic_detail").is_none());
    }

    #[test]
    fn instance_lifecycle_stats_network_power_and_header_parity() {
        let cfg = text_of(
            r#"{"schema_version":2,"protocol":"masque","auto":true,"noize":"stealth","tun_mtu":1240,"extra":{"AETHER_OFFLINE_GUARD":"1"}}"#,
        );
        assert_eq!(aether_schema_version(), 2);
        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let val = take(unsafe { aether_config_validate(cfg.as_ptr()) });
        assert_eq!(val["valid"], json!(true), "{val}");

        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let created = take(unsafe { aether_instance_new(cfg.as_ptr()) });
        assert_eq!(created["ok"], json!(true), "{created}");
        let id = created["instance"].as_u64().expect("instance id");

        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let upd = take(unsafe {
            aether_instance_update_config(
                id,
                text_of(r#"{"routing":{"block":"ads.example"}}"#).as_ptr(),
            )
        });
        assert_eq!(upd["ok"], json!(true), "{upd}");
        assert_eq!(upd["applied"], json!(1));

        // SAFETY: Test passes null or a live NUL-terminated `CString` pointer to the `aether_*` FFI export.
        let net = take(unsafe {
            aether_instance_notify_network_changed(id, text_of("8.8.8.8, 9.9.9.9").as_ptr())
        });
        assert_eq!(net["ok"], json!(true), "{net}");
        assert_eq!(net["generation"], json!(1));

        let pwr = take(aether_instance_notify_power_state(id, 1));
        assert_eq!(pwr["ok"], json!(true), "{pwr}");
        assert_eq!(pwr["idle"], json!(true));

        let snap = take(aether_instance_stats(id));
        assert_eq!(snap["ok"], json!(true), "{snap}");
        assert_eq!(snap["protocol"], json!("masque"));
        assert!(snap.get("tx_bps").is_some());
        assert!(snap.get("rx_bps").is_some());
        assert!(snap.get("network_state").is_some());

        let freed = take(aether_instance_free(id));
        assert_eq!(freed["ok"], json!(true), "{freed}");

        // Verify aether.h declares every exported C symbol (zero header drift).
        let header = include_str!("../include/aether.h");
        for sym in [
            "aether_version",
            "aether_schema_version",
            "aether_config_validate",
            "aether_string_free",
            "aether_set_log_cb",
            "aether_register_protect_fd_cb",
            "aether_instance_new",
            "aether_instance_update_config",
            "aether_instance_set_protect_fd_cb",
            "aether_instance_set_event_cb",
            "aether_instance_start",
            "aether_instance_stop",
            "aether_instance_stats",
            "aether_instance_notify_network_changed",
            "aether_instance_notify_power_state",
            "aether_instance_free",
            "aether_job_poll",
            "aether_job_cancel",
            "aether_job_free",
            "aether_identity_open",
            "aether_identity_summary",
            "aether_identity_free",
            "aether_scan_start",
            "aether_verify_start",
            "aether_tunnel_start",
            "aether_core_start",
            "aether_team_sign_in",
            "aether_team_code_request",
            "aether_team_code_resend",
            "aether_team_code_submit",
            "aether_team_session_free",
            "aether_team_token_set",
            "aether_team_token_clear",
            "aether_stats_snapshot",
            "aether_profile_apply",
            "aether_reload",
        ] {
            assert!(header.contains(sym), "aether.h is missing {sym}");
        }
    }
}
