//! Battery and idle-activity defaults selected by `--efficient`.

pub(crate) fn enabled() -> bool {
    crate::settings::flag("AETHER_EFFICIENT")
}

pub(crate) fn default_noize_profile(normal: &'static str) -> &'static str {
    if enabled() {
        "off"
    } else {
        normal
    }
}

pub(crate) fn wireguard_keepalive_secs() -> u16 {
    if enabled() {
        25
    } else {
        5
    }
}

pub(crate) fn masque_keepalive_secs(normal: u64) -> u64 {
    if enabled() {
        60
    } else {
        normal
    }
}

pub(crate) fn reconnect_delay_secs() -> u64 {
    if enabled() {
        10
    } else {
        2
    }
}
