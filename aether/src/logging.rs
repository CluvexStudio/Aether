use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use log::{Level, Log, Metadata, Record};
use parking_lot::Mutex;

const DEFAULT_MAX_MB: u64 = 10;
const MIN_MAX_MB: u64 = 1;
const MAX_MAX_MB: u64 = 1024;
const DEFAULT_MAX_FILES: usize = 5;
const MAX_MAX_FILES: usize = 50;
const CHANNEL_CAPACITY: usize = 2048;
const MAX_MSG_BYTES: usize = 16 * 1024;
const DEDUP_WINDOW: Duration = Duration::from_secs(2);
const DEDUP_MAX_HOLD: u64 = 1000;
const DISK_ERR_WARN_INTERVAL: Duration = Duration::from_secs(60);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactMode {
    /// Hard secret scrubbing only (Bearer/Authorization/private keys).
    Off,
    /// Hard secret scrubbing + WARP device UUID, client_id, tunnel IPv6 host bits, exit IPv4 tail.
    Safe,
    /// `Safe` + destination hosts/IPs on socks/routing/dns targets.
    Strict,
}

impl RedactMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "false" | "none" => Some(Self::Off),
            "safe" | "1" | "true" | "pii" => Some(Self::Safe),
            "strict" | "full" => Some(Self::Strict),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Safe => "safe",
            Self::Strict => "strict",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub level: String,
    pub format: LogFormat,
    pub redact: RedactMode,
    pub file: Option<PathBuf>,
    pub max_bytes: u64,
    pub max_files: usize,
    pub ephemeral: bool,
}

impl LogConfig {
    pub fn from_settings() -> Self {
        let level = crate::settings::var("AETHER_LOG_LEVEL")
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "error" | "warn" | "info" | "debug" | "trace"))
            .unwrap_or_else(|| "info".to_string());

        let format = crate::settings::var("AETHER_LOG_FORMAT")
            .ok()
            .and_then(|v| LogFormat::parse(&v))
            .unwrap_or(LogFormat::Text);

        let redact = crate::settings::var("AETHER_LOG_REDACT")
            .ok()
            .and_then(|v| RedactMode::parse(&v))
            .unwrap_or(RedactMode::Off);

        let file = crate::settings::var("AETHER_LOG_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(|raw| resolve_log_file_path(&raw));

        let max_mb = crate::settings::var("AETHER_LOG_MAX_MB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_MAX_MB)
            .clamp(MIN_MAX_MB, MAX_MAX_MB);

        let max_files = crate::settings::var("AETHER_LOG_MAX_FILES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_FILES)
            .min(MAX_MAX_FILES);

        let ephemeral = crate::settings::flag("AETHER_EPHEMERAL");

        Self {
            level,
            format,
            redact,
            file,
            max_bytes: max_mb.saturating_mul(1024 * 1024),
            max_files,
            ephemeral,
        }
    }
}

enum WriterCmd {
    Line(String),
    Flush(mpsc::SyncSender<()>),
}

struct DedupState {
    last_key: Option<(Level, String, String)>,
    suppressed: u64,
    window_start: Instant,
}

impl DedupState {
    fn new() -> Self {
        Self {
            last_key: None,
            suppressed: 0,
            window_start: Instant::now(),
        }
    }

    /// Returns `(suppressed_flush_line, should_emit_current)`.
    fn observe(&mut self, level: Level, target: &str, msg: &str, now: Instant) -> (Option<(Level, String, u64)>, bool) {
        if let Some((prev_lvl, prev_tgt, prev_msg)) = &self.last_key {
            if *prev_lvl == level
                && prev_tgt == target
                && prev_msg == msg
                && now.duration_since(self.window_start) < DEDUP_WINDOW
                && self.suppressed < DEDUP_MAX_HOLD
            {
                self.suppressed = self.suppressed.saturating_add(1);
                return (None, false);
            }
            let flush = if self.suppressed > 0 {
                let out = Some((*prev_lvl, prev_tgt.clone(), self.suppressed));
                self.suppressed = 0;
                out
            } else {
                None
            };
            self.last_key = Some((level, target.to_string(), msg.to_string()));
            self.window_start = now;
            (flush, true)
        } else {
            self.last_key = Some((level, target.to_string(), msg.to_string()));
            self.window_start = now;
            (None, true)
        }
    }

    fn take_pending(&mut self) -> Option<(Level, String, u64)> {
        if self.suppressed > 0 {
            let count = self.suppressed;
            self.suppressed = 0;
            if let Some((lvl, tgt, _)) = &self.last_key {
                return Some((*lvl, tgt.clone(), count));
            }
        }
        None
    }
}

struct AetherLogger {
    filter: env_logger::Logger,
    format: LogFormat,
    redact: RedactMode,
    run_id: String,
    dedup: Mutex<DedupState>,
    file_tx: Option<SyncSender<WriterCmd>>,
    dropped_file_logs: &'static AtomicU64,
}

static LOGGER: OnceLock<AetherLogger> = OnceLock::new();
static RUN_ID: OnceLock<String> = OnceLock::new();
static DROPPED_FILE_LOGS: AtomicU64 = AtomicU64::new(0);

/// Anchors a relative `--log-file` path under `--data-dir` (`AETHER_CONFIG_DIR`) when set,
/// while preserving absolute paths unchanged (so systemd/Android services with read-only `/` CWD work).
pub fn resolve_log_file_path(raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        return p;
    }
    if let Ok(data_dir) = crate::settings::var("AETHER_CONFIG_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(p);
        }
    }
    p
}

/// Sanitizes and redacts a log message for external FFI callbacks (`aether_set_log_cb`)
/// so Android/desktop SDK hosts inherit the exact same secret-scrubbing and `--log-redact` policy.
pub fn format_for_callback(target: &str, raw: &str) -> String {
    let mode = crate::settings::var("AETHER_LOG_REDACT")
        .ok()
        .and_then(|v| RedactMode::parse(&v))
        .unwrap_or(RedactMode::Off);
    let sanitized = sanitize_message(raw, MAX_MSG_BYTES);
    redact_message(&sanitized, target, mode)
}

/// Returns the 8-hex correlation ID generated for this process run.
pub fn run_id() -> &'static str {
    RUN_ID
        .get_or_init(|| format!("{:08x}", rand::random::<u32>()))
        .as_str()
}

/// Drop guard that flushes queued file log lines when the runtime exits.
pub struct LogGuard;

impl Drop for LogGuard {
    fn drop(&mut self) {
        flush();
    }
}

/// Flushes pending deduplicated notices and drains the asynchronous log-file writer.
pub fn flush() {
    if let Some(logger) = LOGGER.get() {
        logger.flush();
    }
}

/// Initializes Aether's structured logger from active settings.
/// Coexists safely with FFI (`aether_set_log_cb`): if another global logger is already installed,
/// skips installing a duplicate without spawning an unused writer thread.
pub fn init() -> LogGuard {
    let cfg = LogConfig::from_settings();
    let default_filter = format!("info,aether={}", cfg.level);
    let filter_logger = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(default_filter),
    )
    .build();
    let max_level = filter_logger.filter();
    let rid = run_id().to_string();

    if LOGGER.get().is_some() {
        return LogGuard;
    }

    let mut ephemeral_file_warning = false;
    let mut file_open_warning: Option<String> = None;
    let mut active_file_label = "stderr".to_string();
    let file_tx = match (&cfg.file, cfg.ephemeral) {
        (Some(_), true) => {
            ephemeral_file_warning = true;
            None
        }
        (Some(path), false) => match RotatingFileWriter::open(path.clone(), cfg.max_bytes, cfg.max_files) {
            Ok(writer) => {
                active_file_label = path.display().to_string();
                Some(spawn_file_writer(writer, cfg.format, rid.clone()))
            }
            Err(e) => {
                file_open_warning = Some(format!(
                    "[-] cannot open --log-file '{}': {e}; continuing on stderr only",
                    path.display()
                ));
                None
            }
        },
        (None, _) => None,
    };

    let logger = AetherLogger {
        filter: filter_logger,
        format: cfg.format,
        redact: cfg.redact,
        run_id: rid.clone(),
        dedup: Mutex::new(DedupState::new()),
        file_tx,
        dropped_file_logs: &DROPPED_FILE_LOGS,
    };

    if LOGGER.set(logger).is_ok() {
        if let Some(installed) = LOGGER.get() {
            if log::set_logger(installed).is_ok() {
                log::set_max_level(max_level);
            }
        }
    }

    if ephemeral_file_warning {
        log::warn!("[-] --log-file ignored because --ephemeral zero-disk mode is active");
    }
    if let Some(warn) = file_open_warning {
        log::warn!("{warn}");
    }
    log::info!(
        "Aether v{} run={} os={}/{} pid={} log_format={} log_redact={} log_sink={}",
        env!("CARGO_PKG_VERSION"),
        rid,
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::process::id(),
        cfg.format.as_str(),
        cfg.redact.as_str(),
        active_file_label,
    );

    LogGuard
}

impl AetherLogger {
    fn emit_formatted(&self, level: Level, target: &str, msg: &str) {
        let now = Utc::now();
        let line = format_record(self.format, now, &self.run_id, level, target, msg);
        {
            let mut err = io::stderr().lock();
            let _ = err.write_all(line.as_bytes());
        }
        if let Some(tx) = &self.file_tx {
            match tx.try_send(WriterCmd::Line(line)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    self.dropped_file_logs.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {}
            }
        }
    }
}

impl Log for AetherLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter.enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.filter.matches(record) {
            return;
        }
        let target = record.target();
        let raw = record.args().to_string();
        let sanitized = sanitize_message(&raw, MAX_MSG_BYTES);
        let cleaned = redact_message(&sanitized, target, self.redact);

        let (suppressed, emit_now) = {
            let mut dedup = self.dedup.lock();
            dedup.observe(record.level(), target, &cleaned, Instant::now())
        };

        if let Some((prev_lvl, prev_tgt, count)) = suppressed {
            self.emit_formatted(
                prev_lvl,
                &prev_tgt,
                &format!("(previous log line repeated {count} more time(s))"),
            );
        }
        if emit_now {
            self.emit_formatted(record.level(), target, &cleaned);
        }
    }

    fn flush(&self) {
        let pending = self.dedup.lock().take_pending();
        if let Some((lvl, tgt, count)) = pending {
            self.emit_formatted(
                lvl,
                &tgt,
                &format!("(previous log line repeated {count} more time(s))"),
            );
        }
        let _ = io::stderr().flush();
        if let Some(tx) = &self.file_tx {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(WriterCmd::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(FLUSH_TIMEOUT);
            }
        }
    }
}

fn spawn_file_writer(
    mut writer: RotatingFileWriter,
    format: LogFormat,
    run_id: String,
) -> SyncSender<WriterCmd> {
    let (tx, rx) = mpsc::sync_channel::<WriterCmd>(CHANNEL_CAPACITY);
    let _ = std::thread::Builder::new()
        .name("aether-log-writer".into())
        .spawn(move || {
            let mut last_disk_err: Option<Instant> = None;
            while let Ok(cmd) = rx.recv() {
                let dropped = DROPPED_FILE_LOGS.swap(0, Ordering::Relaxed);
                if dropped > 0 {
                    let note = format_record(
                        format,
                        Utc::now(),
                        &run_id,
                        Level::Warn,
                        "aether::logging",
                        &format!("[-] log file writer dropped {dropped} line(s) under disk backpressure"),
                    );
                    report_disk_error(&mut last_disk_err, writer.write_line(&note));
                }
                match cmd {
                    WriterCmd::Line(line) => {
                        report_disk_error(&mut last_disk_err, writer.write_line(&line));
                    }
                    WriterCmd::Flush(ack) => {
                        report_disk_error(&mut last_disk_err, writer.flush());
                        let _ = ack.try_send(());
                    }
                }
            }
            let _ = writer.flush();
        });
    tx
}

fn report_disk_error(last_warn: &mut Option<Instant>, res: io::Result<()>) {
    if let Err(err) = res {
        let now = Instant::now();
        if last_warn.is_none_or(|prev| now.duration_since(prev) >= DISK_ERR_WARN_INTERVAL) {
            *last_warn = Some(now);
            let _ = writeln!(io::stderr(), "[-] aether log file write failed: {err}");
        }
    }
}

pub struct RotatingFileWriter {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    written: u64,
    file: Option<BufWriter<File>>,
}

impl RotatingFileWriter {
    pub fn open(path: PathBuf, max_bytes: u64, max_files: usize) -> io::Result<Self> {
        ensure_not_symlink(&path)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = open_append_private(&path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes: max_bytes.max(1024),
            max_files,
            written,
            file: Some(BufWriter::with_capacity(8192, file)),
        })
    }

    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let len = line.len() as u64;
        if self.written > 0 && self.written.saturating_add(len) > self.max_bytes {
            self.rotate()?;
        }
        if self.file.is_none() {
            ensure_not_symlink(&self.path)?;
            let f = open_append_private(&self.path)?;
            self.written = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(BufWriter::with_capacity(8192, f));
        }
        if let Some(w) = self.file.as_mut() {
            w.write_all(line.as_bytes())?;
            w.flush()?;
            self.written = self.written.saturating_add(len);
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(w) = self.file.as_mut() {
            w.flush()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut w) = self.file.take() {
            let _ = w.flush();
        }
        ensure_not_symlink(&self.path)?;

        if self.max_files == 0 {
            let f = open_truncate_private(&self.path)?;
            self.written = 0;
            self.file = Some(BufWriter::with_capacity(8192, f));
            return Ok(());
        }

        // Shift .N-1 -> .N down to active -> .1; remove destination first for Windows rename semantics.
        for idx in (1..=self.max_files).rev() {
            let dst = rotated_path(&self.path, idx);
            let src = if idx == 1 {
                self.path.clone()
            } else {
                rotated_path(&self.path, idx - 1)
            };
            if !src.exists() {
                continue;
            }
            ensure_not_symlink(&dst)?;
            if dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            if let Err(err) = fs::rename(&src, &dst) {
                // On Windows a viewer may hold a transient handle; reopen active file without crashing.
                let f = open_append_private(&self.path)?;
                self.written = f.metadata().map(|m| m.len()).unwrap_or(0);
                self.file = Some(BufWriter::with_capacity(8192, f));
                return Err(err);
            }
        }

        let f = open_append_private(&self.path)?;
        self.written = 0;
        self.file = Some(BufWriter::with_capacity(8192, f));
        Ok(())
    }
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to write log to symlink '{}'", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn open_append_private(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn open_truncate_private(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Formats one log line in UTC RFC 3339 millisecond precision (Text or structured JSONL).
pub fn format_record(
    format: LogFormat,
    now: chrono::DateTime<Utc>,
    run_id: &str,
    level: Level,
    target: &str,
    msg: &str,
) -> String {
    let ts = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    match format {
        LogFormat::Text => {
            let lvl = format!("{:<5}", level.as_str());
            format!("[{ts} {lvl} {target}] {msg}\n")
        }
        LogFormat::Json => {
            let ts_ms = now.timestamp_millis();
            let target_json = serde_json::to_string(target).unwrap_or_else(|_| "\"\"".to_string());
            let msg_json = serde_json::to_string(msg).unwrap_or_else(|_| "\"\"".to_string());
            let fields = extract_kv_fields(msg);
            if fields.is_empty() {
                format!(
                    "{{\"ts\":\"{ts}\",\"ts_ms\":{ts_ms},\"run\":\"{run_id}\",\"level\":\"{}\",\"target\":{target_json},\"msg\":{msg_json}}}\n",
                    level.as_str()
                )
            } else {
                let fields_json =
                    serde_json::to_string(&fields).unwrap_or_else(|_| "{}".to_string());
                format!(
                    "{{\"ts\":\"{ts}\",\"ts_ms\":{ts_ms},\"run\":\"{run_id}\",\"level\":\"{}\",\"target\":{target_json},\"msg\":{msg_json},\"fields\":{fields_json}}}\n",
                    level.as_str()
                )
            }
        }
    }
}

/// Strips ANSI escape sequences, escapes CR/LF and control characters to block log forging,
/// and caps record size cleanly on a UTF-8 character boundary.
pub fn sanitize_message(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip CSI (`ESC [ ... final`) and OSC (`ESC ] ... BEL/ST`) terminal escape sequences.
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push(' '),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
        if out.len() >= max_bytes {
            break;
        }
    }
    if out.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("...[truncated]");
    } else if out.len() == max_bytes && chars.peek().is_some() {
        out.push_str("...[truncated]");
    }
    out
}

/// Extracts `key=value` tokens from a log message for machine-queryable JSONL fields.
pub fn extract_kv_fields(msg: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_tok in msg.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        let Some((key, val)) = tok.split_once('=') else {
            continue;
        };
        if !is_valid_field_key(key) || val.is_empty() {
            continue;
        }
        let clean_val = val.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | ']'));
        if !clean_val.is_empty() {
            map.insert(key.to_string(), clean_val.to_string());
        }
    }
    map
}

fn is_valid_field_key(k: &str) -> bool {
    if k.is_empty() || k.len() > 32 {
        return false;
    }
    let mut bytes = k.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase() && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Applies always-on secret scrubbing plus optional `Safe`/`Strict` PII redaction.
pub fn redact_message(msg: &str, target: &str, mode: RedactMode) -> String {
    let mut out = scrub_hard_secrets(msg);
    if mode == RedactMode::Off {
        return out;
    }
    out = scrub_safe_pii(&out);
    if mode == RedactMode::Strict && is_traffic_target(target) {
        out = scrub_strict_traffic(&out);
    }
    out
}

fn is_traffic_target(target: &str) -> bool {
    target.starts_with("aether::socks")
        || target.starts_with("aether::routing")
        || target.starts_with("aether::local_dns")
        || target.starts_with("aether::resolver")
}

/// Always-on scrubber for credentials (Bearer/Basic tokens, Authorization headers, key=secret values).
fn scrub_hard_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let rest = &input[i..];
        if let Some(hdr_len) =
            starts_with_ci_any(rest, &["authorization: ", "proxy-authorization: "])
        {
            out.push_str(&rest[..hdr_len]);
            let mut after = &rest[hdr_len..];
            let mut consumed = hdr_len;
            if let Some(scheme_len) = starts_with_ci_any(after, &["bearer ", "basic ", "token "]) {
                out.push_str(&after[..scheme_len]);
                after = &after[scheme_len..];
                consumed += scheme_len;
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
        if let Some(prefix_len) = starts_with_ci_any(
            rest,
            &[
                "bearer ",
                "access_token=",
                "private_key=",
                "secret_key=",
                "api_token=",
                "proxy_auth=",
            ],
        ) {
            out.push_str(&rest[..prefix_len]);
            let after = &rest[prefix_len..];
            let val_len = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | '\\')
                })
                .unwrap_or(after.len());
            if val_len > 0 {
                out.push_str("[REDACTED]");
                i += prefix_len + val_len;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn starts_with_ci_any(s: &str, prefixes: &[&str]) -> Option<usize> {
    for &p in prefixes {
        if s.len() >= p.len()
            && s.is_char_boundary(p.len())
            && s[..p.len()].eq_ignore_ascii_case(p)
        {
            return Some(p.len());
        }
    }
    None
}

/// Masks WARP device UUIDs, `client_id` payloads, tunnel IPv6 host portions, and exit IPv4 tails.
fn scrub_safe_pii(input: &str) -> String {
    let mut s = input.to_string();
    // Redact `client_id` raw/decoded lines completely after the colon.
    if let Some(pos) = s.find("client_id") {
        if let Some(colon) = s[pos..].find(':') {
            let cut = pos + colon + 1;
            s.truncate(cut);
            s.push_str(" [REDACTED]");
            return s;
        }
    }

    // Redact `ipv6=<addr>` keeping only the /48 prefix (first 3 hextets).
    s = redact_prefixed_token(&s, "ipv6=", mask_ipv6);
    // Redact `device=<uuid>` or `device <uuid>` keeping first 4 + last 4 chars.
    s = redact_prefixed_token(&s, "device=", mask_uuid_or_id);
    s = redact_prefixed_token(&s, "device ", mask_uuid_or_id);
    // Redact `exit: <ip>,` keeping only the first 2 IPv4 octets (or /48 for IPv6).
    s = redact_prefixed_token(&s, "exit: ", mask_ip_tail);
    s
}

fn scrub_strict_traffic(input: &str) -> String {
    let mut s = redact_prefixed_token(input, "connect ", |_| "[REDACTED]".to_string());
    s = redact_prefixed_token(&s, "ip=", |_| "[REDACTED]".to_string());
    s = redact_prefixed_token(&s, "direct tcp ", |_| "[REDACTED]".to_string());
    s = redact_prefixed_token(&s, "direct udp ", |_| "[REDACTED]".to_string());
    s = redact_prefixed_token(&s, "block tcp ", |_| "[REDACTED]".to_string());
    s = redact_prefixed_token(&s, "block udp ", |_| "[REDACTED]".to_string());
    s = redact_prefixed_token(&s, "resolved udp ", |_| "[REDACTED]".to_string());
    s
}

fn redact_prefixed_token<F>(input: &str, prefix: &str, mask: F) -> String
where
    F: Fn(&str) -> String,
{
    if !input.contains(prefix) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx + prefix.len()]);
        let after = &rest[idx + prefix.len()..];
        let tok_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '\\'))
            .unwrap_or(after.len());
        let token = &after[..tok_end];
        if !token.is_empty() {
            out.push_str(&mask(token));
        }
        rest = &after[tok_end..];
    }
    out.push_str(rest);
    out
}

fn mask_uuid_or_id(tok: &str) -> String {
    if tok.len() >= 12 && tok.is_ascii() {
        format!("{}...{}", &tok[..4], &tok[tok.len() - 4..])
    } else {
        "[REDACTED]".to_string()
    }
}

fn mask_ipv6(tok: &str) -> String {
    let mut parts = tok.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c)) if !a.is_empty() => format!("{a}:{b}:{c}::[REDACTED]"),
        _ => "[REDACTED]".to_string(),
    }
}

fn mask_ip_tail(tok: &str) -> String {
    if let Ok(ip) = tok.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.x.x", o[0], o[1])
            }
            std::net::IpAddr::V6(_) => mask_ipv6(tok),
        }
    } else {
        tok.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_and_blocks_crlf_log_forging() {
        let evil = "ok\r\n[2026-12-12T00:00:00.000Z INFO fake] injected \x1b[31mred\x1b[0m\x1b]0;title\x07end";
        let clean = sanitize_message(evil, 4096);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\x1b'));
        assert!(clean.contains("\\r\\n[2026-12-12"));
        assert!(clean.contains("redend"));

        let long = "a".repeat(200);
        let capped = sanitize_message(&long, 32);
        assert!(capped.ends_with("...[truncated]"));
        assert!(capped.len() <= 32 + "...[truncated]".len());
    }

    #[test]
    fn redact_hard_secrets_always_and_pii_by_mode() {
        let secret_line = "Authorization: Bearer superSecretToken1234567890 Proxy-Authorization: Basic dXNlcjpwYXNz access_token=tok999999999999";
        let off = redact_message(secret_line, "aether::account", RedactMode::Off);
        assert!(!off.contains("superSecretToken"));
        assert!(!off.contains("dXNlcjpwYXNz"));
        assert!(!off.contains("tok999999"));
        assert!(off.contains("Authorization: Bearer [REDACTED]"));
        assert!(off.contains("Proxy-Authorization: Basic [REDACTED]"));
        assert!(off.contains("access_token=[REDACTED]"));

        let id_line = "[+] identity ready: device=912cdfa0-4a66-4466-87ed-4d29f21a618a ipv4=172.16.0.2 ipv6=2606:4700:110:8af6:d835:c36:1ac:f500";
        let safe = redact_message(id_line, "aether", RedactMode::Safe);
        assert!(safe.contains("device=912c...618a"));
        assert!(!safe.contains("4a66-4466"));
        assert!(safe.contains("ipv6=2606:4700:110::[REDACTED]"));
        assert!(!safe.contains("f500"));

        let exit_line = "[+] masque exit: 104.28.214.161, IR via FRA, 414ms";
        let safe_exit = redact_message(exit_line, "aether::exitloc", RedactMode::Safe);
        assert!(safe_exit.contains("exit: 104.28.x.x,"));

        let client_id_line = "[account] received client_id from API: \"txfw\"";
        let safe_cid = redact_message(client_id_line, "aether::account", RedactMode::Safe);
        assert!(!safe_cid.contains("txfw"));
        assert!(safe_cid.contains("[REDACTED]"));

        let socks_line = "[socks] connect vpn.mozilla.org:443 ip=151.101.1.91 dns_ms=99";
        let safe_socks = redact_message(socks_line, "aether::socks", RedactMode::Safe);
        assert!(safe_socks.contains("vpn.mozilla.org:443"));
        let strict_socks = redact_message(socks_line, "aether::socks", RedactMode::Strict);
        assert!(!strict_socks.contains("vpn.mozilla.org"));
        assert!(!strict_socks.contains("151.101.1.91"));
        assert!(strict_socks.contains("dns_ms=99"));
    }

    #[test]
    fn json_format_extracts_structured_kv_fields_and_rfc3339_ts() {
        let now = Utc::now();
        let line = format_record(
            LogFormat::Json,
            now,
            "deadbeef",
            Level::Debug,
            "aether::quic",
            "[quic] telemetry rtt=98ms cwnd=52KB pmtu=1452, lost=0",
        );
        let val: serde_json::Value = serde_json::from_str(line.trim()).expect("valid jsonl");
        assert_eq!(val["run"], "deadbeef");
        assert_eq!(val["level"], "DEBUG");
        assert_eq!(val["target"], "aether::quic");
        assert!(val["ts"].as_str().unwrap().ends_with('Z'));
        assert_eq!(val["fields"]["rtt"], "98ms");
        assert_eq!(val["fields"]["cwnd"], "52KB");
        assert_eq!(val["fields"]["pmtu"], "1452");
        assert_eq!(val["fields"]["lost"], "0");
    }

    #[test]
    fn dedup_collapses_identical_burst_and_flushes_count() {
        let mut dedup = DedupState::new();
        let t0 = Instant::now();
        assert_eq!(dedup.observe(Level::Debug, "aether::tls", "same", t0), (None, true));
        assert_eq!(dedup.observe(Level::Debug, "aether::tls", "same", t0), (None, false));
        assert_eq!(dedup.observe(Level::Debug, "aether::tls", "same", t0), (None, false));
        let (flushed, emit) = dedup.observe(Level::Info, "aether::tls", "different", t0);
        assert_eq!(flushed, Some((Level::Debug, "aether::tls".to_string(), 2)));
        assert!(emit);
    }

    #[test]
    fn rotating_file_writer_rotates_and_bounds_file_count() {
        let dir = std::env::temp_dir().join(format!(
            "aether-log-rotate-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let path = dir.join("aether.log");
        let mut writer = RotatingFileWriter::open(path.clone(), 1024, 2).expect("open writer");
        let chunk = format!("{}\n", "x".repeat(400));
        for _ in 0..10 {
            writer.write_line(&chunk).expect("write");
        }
        writer.flush().expect("flush");
        assert!(path.exists());
        assert!(rotated_path(&path, 1).exists());
        assert!(rotated_path(&path, 2).exists());
        assert!(!rotated_path(&path, 3).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_dir_anchors_relative_log_file_and_callback_redacts_secrets() {
        let _guard = crate::settings::fresh();
        crate::settings::set("AETHER_CONFIG_DIR", "/var/lib/aether");
        assert_eq!(
            resolve_log_file_path("aether.log"),
            PathBuf::from("/var/lib/aether").join("aether.log")
        );
        let abs = std::env::temp_dir().join("abs-aether.log");
        assert_eq!(resolve_log_file_path(&abs.to_string_lossy()), abs);

        crate::settings::set("AETHER_LOG_REDACT", "safe");
        let cb_msg = format_for_callback(
            "aether::account",
            "Authorization: Bearer topSecret123456\r\ndevice=912cdfa0-4a66-4466-87ed-4d29f21a618a",
        );
        assert!(!cb_msg.contains("topSecret123456"));
        assert!(!cb_msg.contains('\n'));
        assert!(cb_msg.contains("device=912c...618a"));
    }
}
