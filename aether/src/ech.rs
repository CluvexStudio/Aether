use std::net::IpAddr;
use std::time::Duration;

use boring::ssl::{SslConnector, SslContextBuilder, SslMethod, SslVerifyMode};
use tokio::net::TcpStream;

use crate::error::{AetherError, Result};
use crate::fragment::{FragmentConfig, FragmentingStream};
use crate::tls::{Fingerprint, ALPN_H2_HTTP1};

const TLS_EXT_ECH: u16 = 0xfe0d;
const CLOUDFLARE_BOOTSTRAP_TARGETS: &[(&str, &str)] = &[
    ("162.159.143.174", "api.cloudflareclient.com"),
    ("104.24.4.6", "api.cloudflareclient.com"),
    ("104.18.6.137", "crypto.cloudflare.com"),
    ("104.16.132.229", "cloudflare.com"),
];

pub const FALLBACK_DOH_ENDPOINTS: &[(&str, &str, &str)] = &[
    ("104.16.248.249", "cloudflare-dns.com", "/dns-query"),
    ("104.16.249.249", "cloudflare-dns.com", "/dns-query"),
];

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn load_os_roots(builder: &mut SslContextBuilder) -> Result<()> {
    #[cfg(windows)]
    {
        let added = crate::tls::load_os_roots(builder);
        if added == 0 {
            return Err(AetherError::Tls(
                "failed to load any root CA certificates from Windows ROOT store".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() && builder.set_ca_file(trimmed).is_ok() {
                return Ok(());
            }
        }
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-bundle.crt",
        ] {
            if std::path::Path::new(path).is_file() && builder.set_ca_file(path).is_ok() {
                return Ok(());
            }
        }
        if let Ok(dir) = std::env::var("SSL_CERT_DIR") {
            let trimmed = dir.trim();
            if !trimmed.is_empty()
                && builder
                    .load_verify_locations(None, Some(std::path::Path::new(trimmed)))
                    .is_ok()
            {
                return Ok(());
            }
        }
        for dir in [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ] {
            let path = std::path::Path::new(dir);
            if path.is_dir() && builder.load_verify_locations(None, Some(path)).is_ok() {
                return Ok(());
            }
        }
        builder
            .set_default_verify_paths()
            .map_err(|e| AetherError::Tls(format!("load OS root CAs: {e}")))
    }
}

pub fn build_seed_ech_config_list(public_name: &str) -> Option<Vec<u8>> {
    let name = public_name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 255 {
        return None;
    }
    let mut body = Vec::with_capacity(50 + name.len());
    body.push(0x00);
    body.extend_from_slice(&0x0020u16.to_be_bytes());
    body.extend_from_slice(&32u16.to_be_bytes());
    let mut dummy_pk = [0x42u8; 32];
    dummy_pk[0] &= 248;
    dummy_pk[31] &= 127;
    dummy_pk[31] |= 64;
    body.extend_from_slice(&dummy_pk);
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.push(64);
    body.push(name.len() as u8);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());

    let mut out = Vec::with_capacity(6 + body.len());
    let total = u16::try_from(4 + body.len()).ok()?;
    let cfg_len = u16::try_from(body.len()).ok()?;
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&TLS_EXT_ECH.to_be_bytes());
    out.extend_from_slice(&cfg_len.to_be_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

async fn dial_bootstrap(host: &str, port: u16) -> Result<TcpStream> {
    match crate::upstream::configured() {
        Some(proxy) => proxy.connect_host(host, port).await,
        None => crate::egress::tcp_connect_host(host, port)
            .await
            .map_err(|e| AetherError::Ech(format!("connect {host}:{port}: {e}"))),
    }
}

async fn probe_tls_retry_on_port(
    address: &str,
    port: u16,
    inner_host: &str,
    seed: &[u8],
    fingerprint: &Fingerprint,
    timeout: Duration,
) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let mut last_err = AetherError::Ech(format!("retry bootstrap via {address} failed"));
        for frag in [
            FragmentConfig::tcp_header_only(1),
            FragmentConfig::tls_record_byte1(),
        ] {
            let mut builder = SslConnector::builder(SslMethod::tls())
                .map_err(|e| AetherError::Tls(e.to_string()))?;
            fingerprint.apply(&mut builder, ALPN_H2_HTTP1)?;
            // RFC 9849 section 6.1.6 requires authenticating the client-facing server before trusting retry_configs.
            load_os_roots(&mut builder)?;
            builder.set_verify(SslVerifyMode::PEER);
            let mut config = builder
                .build()
                .configure()
                .map_err(|e| AetherError::Tls(e.to_string()))?;
            config.set_verify_hostname(true);
            fingerprint.prepare(&mut config, ALPN_H2_HTTP1)?;
            config
                .set_ech_config_list(seed)
                .map_err(|e| AetherError::Tls(e.to_string()))?;

            let tcp = dial_bootstrap(address, port).await?;
            let _ = tcp.set_nodelay(true);
            let stream = FragmentingStream::new(tcp, frag);
            match tokio_boring::connect(config, inner_host, stream).await {
                Ok(_) => {
                    return Err(AetherError::Ech(
                        "unexpectedly accepted dummy seed ECH config".into(),
                    ));
                }
                Err(e) => {
                    let message = e.to_string();
                    if message.contains("ECH_REJECTED") {
                        if let Some(retry) = e
                            .ssl()
                            .and_then(|ssl| ssl.get_ech_retry_configs())
                            .filter(|configs| !configs.is_empty())
                            .and_then(crate::tls::usable_retry)
                        {
                            return Ok(retry);
                        }
                        return Err(AetherError::Ech(format!(
                            "retry bootstrap via {address} rejected without usable retry_configs"
                        )));
                    }
                    let err = AetherError::Ech(format!(
                        "retry bootstrap via {address} failed: {message}"
                    ));
                    if !crate::fragment::is_dpi_handshake_error(&message) {
                        return Err(err);
                    }
                    last_err = err;
                }
            }
        }
        Err(last_err)
    })
    .await
    .map_err(|_| AetherError::Ech(format!("retry bootstrap via {address} timed out")))?
}

pub async fn bootstrap_via_tls_retry(
    public_name: &str,
    fingerprint: &Fingerprint,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let seed = build_seed_ech_config_list(public_name)
        .ok_or_else(|| AetherError::Ech(format!("invalid ECH public name {public_name}")))?;
    crate::tls::ensure_offerable(&seed)?;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err = AetherError::Ech("no TLS retry bootstrap target answered".into());
    if public_name.eq_ignore_ascii_case(crate::dns::DEFAULT_ECH_DOMAIN) {
        for &(address, inner_host) in CLOUDFLARE_BOOTSTRAP_TARGETS {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let per_try = remaining.min(Duration::from_secs(4));
            match probe_tls_retry_on_port(address, 443, inner_host, &seed, fingerprint, per_try)
                .await
            {
                Ok(retry) => return Ok(retry),
                Err(e) => {
                    log::debug!("[ech] retry bootstrap via {address} missed: {e}");
                    last_err = e;
                }
            }
        }
    } else {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !remaining.is_zero() {
            let per_try = remaining.min(Duration::from_secs(4));
            match probe_tls_retry_on_port(
                public_name,
                443,
                public_name,
                &seed,
                fingerprint,
                per_try,
            )
            .await
            {
                Ok(retry) => return Ok(retry),
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragment::split_tls_record_at_one;
    use tokio::io::AsyncReadExt;

    #[test]
    fn seed_ech_config_is_offerable_and_loopback_detection_works() {
        let seed = build_seed_ech_config_list("cloudflare-ech.com").unwrap();
        assert!(crate::tls::ensure_offerable(&seed).is_ok());
        assert!(build_seed_ech_config_list("").is_none());

        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("162.159.143.174"));
        assert!(!is_loopback_host("api.cloudflareclient.com"));
    }

    #[test]
    fn split_tls_record_at_one_produces_two_valid_records_and_roundtrips() {
        let mut rec = vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        rec.extend_from_slice(&[0xaa, 0xbb]);
        let (r1, r2) = split_tls_record_at_one(&rec).unwrap();
        assert_eq!(r1, vec![0x16, 0x03, 0x01, 0x00, 0x01, 0x01]);
        assert_eq!(
            r2,
            vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x03, 0x04, 0x05, 0xaa, 0xbb]
        );

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&r1[5..]);
        reassembled.extend_from_slice(&r2[5..5 + 4]);
        assert_eq!(reassembled, &rec[5..10]);

        assert!(split_tls_record_at_one(&[0x17, 0x03, 0x01, 0x00, 0x02, 0x01, 0x02]).is_none());
        assert!(split_tls_record_at_one(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x01]).is_none());
    }

    #[tokio::test]
    async fn fragmenting_stream_ech_split_splits_real_ech_client_hello_and_leaves_plain_untouched() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut h1 = [0u8; 5];
            s1.read_exact(&mut h1).await.unwrap();
            let len1 = u16::from_be_bytes([h1[3], h1[4]]) as usize;
            let mut b1 = vec![0u8; len1];
            s1.read_exact(&mut b1).await.unwrap();

            let mut h2 = [0u8; 5];
            s1.read_exact(&mut h2).await.unwrap();
            let len2 = u16::from_be_bytes([h2[3], h2[4]]) as usize;
            let mut b2 = vec![0u8; len2];
            s1.read_exact(&mut b2).await.unwrap();
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            let mut hp = [0u8; 5];
            s2.read_exact(&mut hp).await.unwrap();
            let lenp = u16::from_be_bytes([hp[3], hp[4]]) as usize;
            let mut bp = vec![0u8; lenp];
            s2.read_exact(&mut bp).await.unwrap();
            drop(s2);

            (len1, b1, b2, lenp)
        });

        let seed = build_seed_ech_config_list("cloudflare-ech.com").unwrap();
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        Fingerprint::default()
            .apply(&mut builder, ALPN_H2_HTTP1)
            .unwrap();
        let connector = builder.build();

        let mut ech_cfg = connector.configure().unwrap();
        ech_cfg.set_ech_config_list(&seed).unwrap();
        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let _ = tokio_boring::connect(
            ech_cfg,
            "api.cloudflareclient.com",
            FragmentingStream::new(tcp1, FragmentConfig::disabled()).with_ech_record_split(true),
        )
        .await;

        let plain_cfg = connector.configure().unwrap();
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        let _ = tokio_boring::connect(
            plain_cfg,
            "api.cloudflareclient.com",
            FragmentingStream::new(tcp2, FragmentConfig::disabled()).with_ech_record_split(false),
        )
        .await;

        let (len1, b1, b2, lenp) = server.await.unwrap();
        assert_eq!(len1, 1, "ECH ClientHello must split record 1 to 1 byte");
        assert_eq!(b1, vec![0x01]);
        let mut combined_body = b1;
        combined_body.extend_from_slice(&b2);
        let mut full_record = vec![0x16, 0x03, 0x01];
        full_record.extend_from_slice(&(combined_body.len() as u16).to_be_bytes());
        full_record.extend_from_slice(&combined_body);
        let parsed = crate::tls::client_hello::parse(&full_record);
        assert!(parsed.offers_ech());
        assert_eq!(parsed.server_name().as_deref(), Some("cloudflare-ech.com"));

        assert!(
            lenp > 100,
            "plain ClientHello with split disabled must remain unsplit"
        );
    }

    #[tokio::test]
    async fn probe_tls_retry_rejects_untrusted_self_signed_mitm_certificate() {
        let _setting = crate::upstream::hold_setting().await;
        let id = crate::account::handshake_identity();
        let cert = boring::x509::X509::from_pem(&id.cert_pem).unwrap();
        let key = boring::pkey::PKey::private_key_from_pem(&id.key_pem).unwrap();
        let mut ab = boring::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        ab.set_certificate(&cert).unwrap();
        ab.set_private_key(&key).unwrap();
        let acceptor = ab.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = tokio_boring::accept(&acceptor, tcp).await;
            }
        });

        let seed = build_seed_ech_config_list("cloudflare-ech.com").unwrap();
        let err = probe_tls_retry_on_port(
            "127.0.0.1",
            addr.port(),
            "api.cloudflareclient.com",
            &seed,
            &Fingerprint::default(),
            Duration::from_secs(5),
        )
        .await
        .expect_err("self-signed MITM cert must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("CERTIFICATE_VERIFY_FAILED") || msg.contains("verify"),
            "expected certificate verification failure, got: {msg}"
        );
        let _ = server.await;
    }

    #[test]
    fn ech_splitter_fuzz_corpus_never_panics() {
        let mut state: u64 = 0xec40_0001_55aa_ff01;
        for _ in 0..5_000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = ((state >> 32) as usize) % 256;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                buf.push((state >> 48) as u8);
            }
            if !buf.is_empty() && (state & 1) == 0 {
                buf[0] = 0x16;
            }
            let _ = split_tls_record_at_one(&buf);
        }
    }
}
