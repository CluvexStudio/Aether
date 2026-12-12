use std::fmt;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rand::{Rng, RngExt};
use tokio::net::UdpSocket;

use crate::error::Result;
use crate::quic;

#[derive(Debug, thiserror::Error)]
pub enum OpenerError {
    #[error("--opener takes auto, stun, quic-v2 or off, not '{0}'")]
    BadSetting(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opener {
    pub stun: bool,
    pub quic_v2: bool,
}

impl Opener {
    pub const NONE: Self = Self {
        stun: false,
        quic_v2: false,
    };

    pub(crate) async fn send(
        self,
        sock: &UdpSocket,
        target: SocketAddr,
        wait: Duration,
        tries: usize,
    ) {
        self.send_stun(sock, target).await;
        if self.quic_v2 {
            quic::send_version_bait(sock, target, wait, tries).await;
        }
    }

    async fn send_stun(self, sock: &UdpSocket, target: SocketAddr) {
        if !self.stun {
            return;
        }
        for check in connectivity_checks() {
            let sent = match sock.peer_addr() {
                Ok(_) => sock.send(&check).await,
                Err(_) => sock.send_to(&check, target).await,
            };
            if let Err(e) = sent {
                log::debug!("[opener] a stun request was not sent: {e}");
            }
        }
    }
}

const FORGOTTEN_AFTER: Duration = Duration::from_secs(15);

pub(crate) struct KeptOpen {
    opener: Opener,
    last_sent: SystemTime,
}

impl KeptOpen {
    pub(crate) fn new(opener: Opener) -> Self {
        Self {
            opener,
            last_sent: SystemTime::now(),
        }
    }

    pub(crate) async fn before_packet(&mut self, sock: &UdpSocket, target: SocketAddr) {
        let now = SystemTime::now();
        let idle = now.duration_since(self.last_sent).unwrap_or_default();
        self.last_sent = now;
        if idle >= FORGOTTEN_AFTER {
            self.opener.send_stun(sock, target).await;
        }
    }
}

impl fmt::Display for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match (self.stun, self.quic_v2) {
            (true, true) => "stun+quic-v2",
            (true, false) => "stun",
            (false, true) => "quic-v2",
            (false, false) => "none",
        })
    }
}

fn choices(setting: &str, quic_v2: bool) -> std::result::Result<Vec<Opener>, OpenerError> {
    let one = |stun, quic_v2| Opener { stun, quic_v2 };
    match setting.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(vec![one(true, quic_v2), one(false, quic_v2)]),
        "stun" => Ok(vec![one(true, false)]),
        "quic-v2" => Ok(vec![one(false, true)]),
        "off" | "none" => Ok(vec![Opener::NONE]),
        _ => Err(OpenerError::BadSetting(setting.trim().to_string())),
    }
}

static ADOPTED: Mutex<Option<Opener>> = Mutex::new(None);

pub fn candidates() -> Result<Vec<Opener>> {
    let setting = crate::settings::var("AETHER_OPENER").unwrap_or_default();
    let mut openers = choices(&setting, quic::quic_v2_bait_enabled())?;
    let adopted = *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(at) = adopted.and_then(|known| openers.iter().position(|o| *o == known)) {
        openers.swap(0, at);
    }
    Ok(openers)
}

pub fn current() -> Result<Opener> {
    Ok(candidates()?[0])
}

pub fn adopt(opener: Opener) {
    *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(opener);
}

pub(crate) fn adopt_named(name: &str) {
    let known = candidates().unwrap_or_default();
    if let Some(opener) = known.into_iter().find(|o| o.to_string() == name) {
        adopt(opener);
    }
}

pub(crate) fn turn() -> Option<Opener> {
    let next = candidates().ok()?.get(1).copied()?;
    adopt(next);
    Some(next)
}

pub(crate) fn forget() {
    *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
const STUN_FINGERPRINT_MASK: u32 = 0x5354_554e;
const PEER_REFLEXIVE_PRIORITY: u32 = 0x6e7f_1eff;

fn connectivity_checks() -> [Vec<u8>; 2] {
    const ICE_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rng = rand::rng();
    let mut username = [b':'; 9];
    for (at, byte) in username.iter_mut().enumerate() {
        if at != 4 {
            *byte = ICE_CHARS[rng.random_range(0..ICE_CHARS.len())];
        }
    }
    let mut tie_breaker = [0u8; 8];
    rng.fill_bytes(&mut tie_breaker);
    [
        connectivity_check(&username, &tie_breaker),
        connectivity_check(&username, &tie_breaker),
    ]
}

fn connectivity_check(username: &[u8], tie_breaker: &[u8; 8]) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut transaction = [0u8; 12];
    let mut integrity = [0u8; 20];
    rng.fill_bytes(&mut transaction);
    rng.fill_bytes(&mut integrity);

    let mut message = Vec::with_capacity(108);
    message.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    message.extend_from_slice(&[0, 0]);
    message.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    message.extend_from_slice(&transaction);
    put_attribute(&mut message, 0x0006, username);
    put_attribute(&mut message, 0xc057, &[0, 1, 0, 10]);
    put_attribute(&mut message, 0x802a, tie_breaker);
    put_attribute(&mut message, 0x0024, &PEER_REFLEXIVE_PRIORITY.to_be_bytes());
    put_attribute(&mut message, 0x0008, &integrity);
    let length = (message.len() - 20 + 8) as u16;
    message[2..4].copy_from_slice(&length.to_be_bytes());
    let fingerprint = crc32(&message) ^ STUN_FINGERPRINT_MASK;
    put_attribute(&mut message, 0x8028, &fingerprint.to_be_bytes());
    message
}

fn put_attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&(value.len() as u16).to_be_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
        })
    })
}
