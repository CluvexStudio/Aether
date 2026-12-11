use std::path::{Path, PathBuf};

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::account::Identity;
use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config field {field} is not valid base64: {reason}")]
    NotBase64 { field: String, reason: String },
    #[error("config field {field} must decode to {expected} bytes, found {found}")]
    WrongLength {
        field: String,
        expected: usize,
        found: usize,
    },
    #[error("{reason}; {}", remedy(.path, .moved.as_deref()))]
    Damaged {
        reason: String,
        path: String,
        moved: Option<std::path::PathBuf>,
    },
    #[error("config encode: {0}")]
    Encode(String),
    #[error("config parse: {0}")]
    Parse(String),
}

fn remedy(path: &str, moved: Option<&Path>) -> String {
    match moved {
        Some(target) => format!(
            "the damaged file was moved to {} so a fresh identity can be provisioned",
            target.display()
        ),
        None => format!("delete {path} to provision a fresh identity"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedIdentity {
    pub device_id: String,
    pub access_token: String,
    #[serde(default)]
    pub cert_pem: String,
    #[serde(default)]
    pub key_pem: String,
    #[serde(default)]
    pub cert_issued_at: u64,
    pub ipv4: String,
    pub ipv6: String,
    pub wg_private_key: String,
    pub wg_peer_public_key: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub gateway_proxy: String,
    #[serde(default)]
    pub assigned_endpoint: String,
}

impl From<&Identity> for PersistedIdentity {
    fn from(id: &Identity) -> Self {
        Self {
            device_id: id.device_id.clone(),
            access_token: id.access_token.clone(),
            cert_pem: String::from_utf8_lossy(&id.cert_pem).to_string(),
            key_pem: String::from_utf8_lossy(&id.key_pem).to_string(),
            cert_issued_at: id.cert_issued_at,
            ipv4: id.ipv4.clone(),
            ipv6: id.ipv6.clone(),
            wg_private_key: base64::engine::general_purpose::STANDARD.encode(id.wg_private_key),
            wg_peer_public_key: base64::engine::general_purpose::STANDARD
                .encode(id.wg_peer_public_key),
            client_id: base64::engine::general_purpose::STANDARD.encode(id.client_id),
            organization: id.organization.clone(),
            gateway_proxy: id.gateway_proxy.clone(),
            assigned_endpoint: id.assigned_endpoint.clone(),
        }
    }
}

fn decode_fixed<const N: usize>(field: &str, value: &str) -> Result<[u8; N]> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|e| {
            AetherError::from(ConfigError::NotBase64 {
                field: field.to_string(),
                reason: e.to_string(),
            })
        })?;

    if decoded.len() != N {
        return Err(AetherError::from(ConfigError::WrongLength {
            field: field.to_string(),
            expected: N,
            found: decoded.len(),
        }));
    }

    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl TryFrom<PersistedIdentity> for Identity {
    type Error = AetherError;

    fn try_from(p: PersistedIdentity) -> Result<Self> {
        let wg_private_key = decode_fixed::<32>("wg_private_key", &p.wg_private_key)?;
        let wg_peer_public_key = decode_fixed::<32>("wg_peer_public_key", &p.wg_peer_public_key)?;

        let client_id = if p.client_id.is_empty() {
            [0u8; 3]
        } else {
            decode_fixed::<3>("client_id", &p.client_id).unwrap_or([0u8; 3])
        };

        Ok(Identity {
            device_id: p.device_id,
            access_token: p.access_token,
            cert_pem: p.cert_pem.into_bytes(),
            key_pem: p.key_pem.into_bytes(),
            cert_issued_at: p.cert_issued_at,
            ipv4: p.ipv4,
            ipv6: p.ipv6,
            wg_private_key,
            wg_peer_public_key,
            client_id,
            organization: p.organization,
            gateway_proxy: p.gateway_proxy,
            assigned_endpoint: p.assigned_endpoint,
            refused: false,
        })
    }
}

fn quarantine_path(path: &str) -> PathBuf {
    let mut target = PathBuf::from(path);
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "aether.toml".to_string());
    target.set_file_name(format!("{name}.corrupt"));
    target
}

fn quarantine(path: &str) -> Option<PathBuf> {
    let target = quarantine_path(path);
    match std::fs::rename(path, &target) {
        Ok(()) => Some(target),
        Err(_) => None,
    }
}

/// Returns true when `--ephemeral` (`AETHER_EPHEMERAL=1`) zero-disk / RAM-only mode is active.
pub fn ephemeral_enabled() -> bool {
    crate::settings::flag("AETHER_EPHEMERAL")
}

pub fn load(path: &str) -> Result<Option<Identity>> {
    if ephemeral_enabled() {
        return Ok(None);
    }
    if !Path::new(path).exists() {
        return Ok(None);
    }

    let text = std::fs::read_to_string(path)?;

    let persisted: PersistedIdentity = match toml::from_str(&text) {
        Ok(value) => value,
        Err(e) => {
            let moved = quarantine(path);
            return Err(ConfigError::Damaged {
                reason: format!("config parse: {e}"),
                path: path.to_string(),
                moved,
            }
            .into());
        }
    };

    match Identity::try_from(persisted) {
        Ok(identity) => Ok(Some(identity)),
        Err(e) => {
            let moved = quarantine(path);
            Err(ConfigError::Damaged {
                reason: e.to_string(),
                path: path.to_string(),
                moved,
            }
            .into())
        }
    }
}

pub(crate) fn write_private_file(target: &Path, contents: &str) -> std::io::Result<()> {
    let directory = target.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = directory {
        std::fs::create_dir_all(dir)?;
    }

    let mut temporary = target.to_path_buf();
    let name = temporary
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "aether.toml".to_string());
    temporary.set_file_name(format!(
        ".{name}.{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));

    let outcome = (|| -> std::io::Result<()> {
        use std::io::Write;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const GENERIC_WRITE: u32 = 0x4000_0000;
            const WRITE_DAC: u32 = 0x0004_0000;
            options.access_mode(GENERIC_WRITE | WRITE_DAC).share_mode(0);
        }

        let mut file = options.open(&temporary)?;

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            if let Err(e) = restrict_windows_acl_handle(file.as_raw_handle()) {
                log::warn!(
                    "[!] could not limit who may read {}: {e}; it is saved with the folder's permissions",
                    temporary.display()
                );
            }
        }

        file.write_all(contents.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
        }

        rename_with_retry(&temporary, target)?;
        Ok(())
    })();

    if outcome.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }

    outcome
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for attempt in 0..4 {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e)
                if cfg!(windows)
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                    && attempt < 3 =>
            {
                last_err = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

/// Runs `f` while holding an advisory cross-process exclusive lock on a sidecar `.lock` file
/// beside `target`, preventing read-modify-write races between concurrent Aether instances.
pub(crate) fn with_file_lock<T>(target: &Path, f: impl FnOnce() -> T) -> std::io::Result<T> {
    if let Some(dir) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut lock_path = target.as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(Path::new(&lock_path))?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = lock_file.as_raw_fd();
        loop {
            // SAFETY: `fd` is borrowed from open `lock_file` which outlives the `flock` call.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        struct UnlockGuard(libc::c_int);
        impl Drop for UnlockGuard {
            fn drop(&mut self) {
                // SAFETY: `UnlockGuard` is dropped before `lock_file`, so `self.0` is still a valid open FD.
                unsafe {
                    libc::flock(self.0, libc::LOCK_UN);
                }
            }
        }
        let _guard = UnlockGuard(fd);
        Ok(f())
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;

        const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
        #[repr(C)]
        struct Overlapped {
            internal: usize,
            internal_high: usize,
            offset: u32,
            offset_high: u32,
            event: *mut c_void,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn LockFileEx(
                file: *mut c_void,
                flags: u32,
                reserved: u32,
                bytes_low: u32,
                bytes_high: u32,
                overlapped: *mut Overlapped,
            ) -> i32;
            fn UnlockFileEx(
                file: *mut c_void,
                reserved: u32,
                bytes_low: u32,
                bytes_high: u32,
                overlapped: *mut Overlapped,
            ) -> i32;
        }
        let handle = lock_file.as_raw_handle();
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: std::ptr::null_mut(),
        };
        // SAFETY: `handle` is borrowed from open `lock_file` and `ov` is a valid zeroed `Overlapped`.
        let ok = unsafe { LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &mut ov) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        struct UnlockGuard(*mut c_void);
        impl Drop for UnlockGuard {
            fn drop(&mut self) {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event: std::ptr::null_mut(),
                };
                // SAFETY: `UnlockGuard` drops before `lock_file`, so `self.0` is a valid open Windows handle.
                unsafe {
                    UnlockFileEx(self.0, 0, 1, 0, &mut ov);
                }
            }
        }
        let _guard = UnlockGuard(handle);
        Ok(f())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = lock_file;
        Ok(f())
    }
}

fn write_private(path: &str, contents: &str) -> Result<()> {
    write_private_file(Path::new(path), contents).map_err(Into::into)
}

#[cfg(windows)]
fn restrict_windows_acl_handle(handle: *mut std::ffi::c_void) -> std::io::Result<()> {
    use std::ffi::c_void;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            sd_out: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    let sddl: Vec<u16> = "D:PAI(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut sd: *mut c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
            || sd.is_null()
        {
            return Err(std::io::Error::last_os_error());
        }

        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let result = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
        {
            Err(std::io::Error::last_os_error())
        } else if present == 0 || dacl.is_null() {
            Err(std::io::Error::other("security descriptor has no DACL"))
        } else {
            let status = SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            if status == 0 {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(status as i32))
            }
        };

        let _ = LocalFree(sd);
        result
    }
}

pub fn save(path: &str, identity: &Identity) -> Result<()> {
    if ephemeral_enabled() {
        return Ok(());
    }
    let persisted = PersistedIdentity::from(identity);
    let text = toml::to_string_pretty(&persisted)
        .map_err(|e| AetherError::from(ConfigError::Encode(e.to_string())))?;
    let target = Path::new(path);
    with_file_lock(target, || write_private(path, &text))?
}

pub fn save_masque_creds(
    path: &str,
    cert_pem: &[u8],
    key_pem: &[u8],
    issued_at: u64,
) -> Result<()> {
    if ephemeral_enabled() {
        return Ok(());
    }
    if !Path::new(path).exists() {
        return Ok(());
    }

    let target = Path::new(path);
    with_file_lock(target, || {
        let text = std::fs::read_to_string(path)?;
        let mut persisted: PersistedIdentity = toml::from_str(&text)
            .map_err(|e| AetherError::from(ConfigError::Parse(e.to_string())))?;

        persisted.cert_pem = String::from_utf8_lossy(cert_pem).to_string();
        persisted.key_pem = String::from_utf8_lossy(key_pem).to_string();
        persisted.cert_issued_at = issued_at;

        let updated = toml::to_string_pretty(&persisted)
            .map_err(|e| AetherError::from(ConfigError::Encode(e.to_string())))?;
        write_private(path, &updated)
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_file_says_what_became_of_it_as_before() {
        let damaged = |moved: Option<&str>| {
            AetherError::from(ConfigError::Damaged {
                reason: "config parse: bad key".into(),
                path: "aether.toml".into(),
                moved: moved.map(std::path::PathBuf::from),
            })
            .detail()
        };
        assert_eq!(
            damaged(None),
            "config parse: bad key; delete aether.toml to provision a fresh identity"
        );
        assert_eq!(
            damaged(Some("aether.toml.corrupt")),
            "config parse: bad key; the damaged file was moved to aether.toml.corrupt so a fresh identity can be provisioned"
        );
    }
    use crate::account::Identity;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-config-test-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    fn sample() -> Identity {
        Identity {
            device_id: "device-1".to_string(),
            access_token: "token-1".to_string(),
            cert_pem: b"-----BEGIN CERTIFICATE-----".to_vec(),
            key_pem: b"-----BEGIN PRIVATE KEY-----".to_vec(),
            cert_issued_at: 1_700_000_000,
            ipv4: "172.16.0.2".to_string(),
            ipv6: "2606:4700::2".to_string(),
            wg_private_key: [7u8; 32],
            wg_peer_public_key: [9u8; 32],
            client_id: [1, 2, 3],
            organization: "example-team".to_string(),
            gateway_proxy: "172.16.0.1:2480".to_string(),
            assigned_endpoint: "162.159.197.2".to_string(),
            refused: false,
        }
    }

    #[test]
    fn saves_and_loads_every_field_including_the_issue_time() {
        let dir = scratch("roundtrip");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        save(path_str, &sample()).expect("save should succeed");
        let loaded = load(path_str)
            .expect("load should succeed")
            .expect("identity");

        assert_eq!(loaded.device_id, "device-1");
        assert_eq!(loaded.access_token, "token-1");
        assert_eq!(loaded.cert_issued_at, 1_700_000_000);
        assert_eq!(loaded.wg_private_key, [7u8; 32]);
        assert_eq!(loaded.wg_peer_public_key, [9u8; 32]);
        assert_eq!(loaded.client_id, [1, 2, 3]);
    }

    #[test]
    fn a_file_that_records_warp_as_an_earlier_build_did_still_loads() {
        let dir = scratch("warprecord");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        let zeros = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let body = format!(
            "device_id = \"d\"\naccess_token = \"t\"\nipv4 = \"172.16.0.2\"\nipv6 = \"::1\"\n\
             wg_private_key = \"{zeros}\"\nwg_peer_public_key = \"{zeros}\"\nwarp_enabled = true\n"
        );
        std::fs::write(&path, body).expect("write");

        let loaded = load(path_str).expect("load").expect("identity");
        assert_eq!(loaded.device_id, "d");
    }

    #[cfg(unix)]
    #[test]
    fn the_secret_file_is_only_readable_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = scratch("perms");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        save(path_str, &sample()).expect("save should succeed");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "found mode {mode:o}, expected 600");
    }

    #[test]
    fn saving_leaves_no_temporary_file_behind() {
        let dir = scratch("atomic");
        let path = dir.join("aether.toml");

        save(path.to_str().unwrap(), &sample()).expect("save should succeed");

        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.ends_with(".tmp"))
            .collect();

        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }

    #[test]
    fn overwriting_an_existing_config_keeps_it_readable() {
        let dir = scratch("overwrite");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        save(path_str, &sample()).expect("first save");
        let mut second = sample();
        second.device_id = "device-2".to_string();
        save(path_str, &second).expect("second save");

        let loaded = load(path_str).expect("load").expect("identity");
        assert_eq!(loaded.device_id, "device-2");
    }

    #[test]
    fn a_corrupt_config_is_reported_and_set_aside_instead_of_panicking() {
        let dir = scratch("corrupt");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        std::fs::write(&path, "this is not = valid toml [[[").expect("write");

        let outcome = load(path_str);
        assert!(outcome.is_err(), "a corrupt config must be an error");
        assert!(
            !path.exists(),
            "the corrupt file should have been moved aside"
        );
        assert!(
            dir.join("aether.toml.corrupt").exists(),
            "the quarantined copy should exist"
        );
    }

    #[test]
    fn a_truncated_key_is_an_error_not_a_panic() {
        let dir = scratch("shortkey");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        let body = "\
device_id = \"d\"
access_token = \"t\"
cert_pem = \"\"
key_pem = \"\"
cert_issued_at = 0
ipv4 = \"172.16.0.2\"
ipv6 = \"::1\"
wg_private_key = \"AAAA\"
wg_peer_public_key = \"AAAA\"
client_id = \"\"
";
        std::fs::write(&path, body).expect("write");

        let outcome = load(path_str);
        assert!(outcome.is_err(), "a short key must be rejected");
        let message = format!("{}", outcome.err().unwrap());
        assert!(
            message.contains("wg_private_key"),
            "the error should name the bad field, got: {message}"
        );
    }

    #[test]
    fn a_key_that_is_not_base64_is_an_error_not_a_panic() {
        let dir = scratch("badbase64");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        let body = "\
device_id = \"d\"
access_token = \"t\"
ipv4 = \"172.16.0.2\"
ipv6 = \"::1\"
wg_private_key = \"!!!not base64!!!\"
wg_peer_public_key = \"AAAA\"
";
        std::fs::write(&path, body).expect("write");

        assert!(load(path_str).is_err());
    }

    #[test]
    fn a_missing_config_is_simply_absent() {
        let dir = scratch("missing");
        let path = dir.join("aether.toml");
        assert!(load(path.to_str().unwrap()).expect("load").is_none());
    }

    #[test]
    fn refreshing_the_masque_credentials_records_the_new_issue_time() {
        let dir = scratch("creds");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        save(path_str, &sample()).expect("save");
        save_masque_creds(path_str, b"new-cert", b"new-key", 1_800_000_000).expect("update");

        let loaded = load(path_str).expect("load").expect("identity");
        assert_eq!(loaded.cert_pem, b"new-cert".to_vec());
        assert_eq!(loaded.key_pem, b"new-key".to_vec());
        assert_eq!(loaded.cert_issued_at, 1_800_000_000);
    }

    #[cfg(unix)]
    #[test]
    fn refreshing_the_credentials_keeps_the_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = scratch("credperms");
        let path = dir.join("aether.toml");
        let path_str = path.to_str().unwrap();

        save(path_str, &sample()).expect("save");
        save_masque_creds(path_str, b"c", b"k", 42).expect("update");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn file_lock_and_write_private_work_on_non_ascii_unicode_paths() {
        let dir = scratch("unicode").join("test-unicode-αβγ");
        let path = dir.join("aether.toml");
        with_file_lock(&path, || {
            write_private_file(&path, "device_id = \"unicode-ok\"").expect("write unicode path");
        })
        .expect("file lock on unicode path");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read unicode path"),
            "device_id = \"unicode-ok\""
        );
    }

    #[test]
    fn ephemeral_mode_writes_zero_files_to_disk() {
        let _ctx = crate::settings::fresh();
        crate::settings::set("AETHER_EPHEMERAL", "1");
        let dir = std::env::temp_dir().join(format!(
            "aether-ephemeral-zero-disk-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_path = dir.join("aether.toml");
        let lastconn_path = dir.join("aether-lastconn.toml");

        let id = sample();
        save(cfg_path.to_str().unwrap(), &id).expect("ephemeral save");
        assert!(load(cfg_path.to_str().unwrap()).unwrap().is_none());
        crate::lastconn::save(
            lastconn_path.to_str().unwrap(),
            "162.159.199.2:4443",
            "off",
            crate::lastconn::CARRIER_MASQUE_H3,
        );
        assert!(crate::lastconn::load(lastconn_path.to_str().unwrap()).is_none());
        assert!(
            !dir.exists(),
            "ephemeral mode must create zero directories or files on disk"
        );
    }
}
