//! The Cloudflare consumer-WARP registration API.
//!
//! Registering turns a fresh install into something that can open a MASQUE tunnel: it returns a
//! device identity, the addresses the tunnel will carry, and the endpoint public key the TLS
//! handshake is verified against.
//!
//! Two calls, and the order is forced. `POST /reg` accepts only a **curve25519** key — the
//! WireGuard shape — so a device is always born as a WireGuard one. `PATCH /reg/{id}` then enrolls
//! a **P-256** key, switches the tunnel type to MASQUE, and only its response carries the endpoint
//! public key. The first key is never used again.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::identity::Identity;
use super::keys::MasqueKeyPair;

type HmacSha256 = Hmac<Sha256>;

/// The API this speaks. Pinned: the path carries the version, and a different one is a different
/// contract, not a newer one.
const API_URL: &str = "https://api.cloudflareclient.com";
const API_VERSION: &str = "v0a4471";

/// The HTTP/2 endpoint the data path dials over TCP.
///
/// A constant, not a name: the MASQUE connection goes to a literal address, so the tunnel needs no
/// DNS of its own to come up. The API does not return this one — the peer endpoints it hands back
/// are the UDP ones — so it is known the way Cloudflare's own clients know it.
pub const ENDPOINT_H2_V4: &str = "162.159.198.2";

/// The HTTP/3 endpoint, over UDP: what registration returns as the peer's endpoint.
///
/// Used when the identity on disk predates this core keeping that address. It is one anycast
/// address for every consumer device rather than something allotted to this one, so an older
/// identity loses nothing by it and does not need registering again.
pub const ENDPOINT_H3_V4: &str = "162.159.198.1";

/// The SNI the MASQUE handshake presents.
pub const CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";

/// What the client says it is. The API answers differently to clients it does not recognise, so
/// these are part of the protocol rather than decoration.
const USER_AGENT: &str = "WARP for Android";
const CLIENT_VERSION: &str = "a-6.35-4471";

#[derive(Debug, thiserror::Error)]
/// Why a call to the endpoint's registration interface did not produce an answer.
pub enum ApiError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("{call} returned {status}")]
    Status { call: &'static str, status: u16 },
    #[error("the enrolled profile carries no peer to connect to")]
    NoPeer,
    #[error("key: {0}")]
    Key(#[from] super::keys::KeyError),
}

#[derive(Serialize)]
struct RegisterRequest {
    key: String,
    install_id: &'static str,
    fcm_token: &'static str,
    tos: String,
    model: &'static str,
    serial_number: String,
    os_version: &'static str,
    key_type: &'static str,
    tunnel_type: &'static str,
    locale: &'static str,
}

#[derive(Serialize)]
struct EnrollRequest {
    key: String,
    key_type: &'static str,
    tunnel_type: &'static str,
    name: &'static str,
}

/// Only the fields this core reads. The API returns a great deal more — account plan, referral
/// counters, waitlist state — and none of it decides anything here.
#[derive(Deserialize)]
struct Profile {
    id: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    account: Account,
    #[serde(default)]
    config: ProfileConfig,
}

#[derive(Deserialize, Default)]
struct Account {
    #[serde(default)]
    license: String,
}

#[derive(Deserialize, Default)]
struct ProfileConfig {
    #[serde(default)]
    peers: Vec<Peer>,
    #[serde(default)]
    interface: Interface,
}

#[derive(Deserialize, Default)]
struct Interface {
    #[serde(default)]
    addresses: Addresses,
}

#[derive(Deserialize, Default)]
struct Addresses {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

#[derive(Deserialize)]
struct Peer {
    /// PEM once the enrolled key is P-256 — this is what the endpoint's certificate is checked
    /// against, over either transport.
    public_key: String,
    /// Where HTTP/3 goes. Written with a placeholder port: `162.159.198.1:0`, `[2606:…]:0`.
    #[serde(default)]
    endpoint: PeerEndpoint,
}

#[derive(Deserialize, Default)]
struct PeerEndpoint {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

/// The address out of an endpoint the API writes as `address:port`, with the port dropped.
///
/// Parsed rather than trimmed: the v6 form is bracketed, and a trim written for the placeholder
/// `:0` would take the wrong bytes the day the API writes a real port. Anything that does not parse
/// is left empty, and the identity then falls back to the known address.
fn endpoint_address(written: &str) -> String {
    written
        .parse::<std::net::SocketAddr>()
        .map(|address| address.ip().to_string())
        .unwrap_or_default()
}

/// Relay and Cloudflare Worker fallback endpoints for environments where direct access to
/// `api.cloudflareclient.com` or `*.workers.dev` is interfered with.
#[derive(Debug, Clone, Default)]
pub struct WarpRegRelayConfig {
    pub relay_base_url: Option<String>,
    pub worker_base_url: Option<String>,
    pub relay_key: Option<String>,
    pub device_hwid: Option<String>,
}

impl WarpRegRelayConfig {
    pub fn from_env() -> Self {
        let non_empty_url = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().trim_end_matches('/').to_string())
                .filter(|v| !v.is_empty())
        };
        let non_empty_raw = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            relay_base_url: non_empty_url("MASQR_WARP_REG_URL"),
            worker_base_url: non_empty_url("MASQR_WARP_WORKER_URL"),
            relay_key: non_empty_raw("MASQR_WARP_REG_KEY"),
            device_hwid: non_empty_raw("MASQR_WARP_DEVICE_HWID"),
        }
    }
}

pub(crate) fn derive_worker_relay_url(relay_base_url: &str) -> Option<String> {
    let trimmed = relay_base_url.trim().trim_end_matches('/');
    trimmed
        .strip_suffix("/warp-reg")
        .map(|origin| format!("{origin}/warp-reg-worker"))
}

/// Register a fresh device and enroll a MASQUE key for it, using environment relay/worker
/// settings as automatic fallbacks when direct registration fails.
pub async fn register() -> Result<Identity, ApiError> {
    register_with_fallback(&WarpRegRelayConfig::from_env()).await
}

/// Register a fresh device and enroll a MASQUE key, trying direct Cloudflare first, then the
/// configured zero-trust relay, then Cloudflare Worker failover (direct and via relay).
pub async fn register_with_fallback(cfg: &WarpRegRelayConfig) -> Result<Identity, ApiError> {
    let first_err = match register_against(
        API_URL,
        None,
        Duration::from_secs(4),
        Duration::from_secs(6),
    )
    .await
    {
        Ok(identity) => return Ok(identity),
        Err(err) => err,
    };

    let relay_key = cfg
        .relay_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let normalized_hwid = normalize_device_hwid(cfg.device_hwid.as_deref());
    let relay_auth = relay_key.map(|k| (k, normalized_hwid.as_str()));

    let mut last_err = first_err;
    let relay_url = cfg
        .relay_base_url
        .as_deref()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let worker_url = cfg
        .worker_base_url
        .as_deref()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty());

    if relay_url.is_none() && worker_url.is_none() {
        return Err(last_err);
    }

    warn!(
        "warp",
        "direct registration unavailable ({last_err}); trying failover relay"
    );

    if let Some(url) = relay_url {
        match register_against(
            url,
            relay_auth,
            Duration::from_secs(5),
            Duration::from_secs(10),
        )
        .await
        {
            Ok(identity) => {
                notice!("warp", "registered via zero-trust relay");
                return Ok(identity);
            }
            Err(err) => {
                let is_rate_limited = matches!(err, ApiError::Status { status: 429, .. });
                warn!(
                    "warp",
                    "relay registration failed ({err}){}",
                    if is_rate_limited {
                        "; failing over to worker"
                    } else {
                        ""
                    }
                );
                last_err = err;
            }
        }
    }

    if let Some(w_url) = worker_url {
        match register_against(
            w_url,
            relay_auth,
            Duration::from_secs(4),
            Duration::from_secs(7),
        )
        .await
        {
            Ok(identity) => {
                notice!("warp", "registered via Cloudflare Worker fallback");
                return Ok(identity);
            }
            Err(err) => {
                warn!("warp", "direct worker registration failed ({err})");
                last_err = err;
            }
        }
    }

    if let Some(url) = relay_url
        && let Some(worker_via_relay) = derive_worker_relay_url(url)
    {
        match register_against(
            &worker_via_relay,
            relay_auth,
            Duration::from_secs(5),
            Duration::from_secs(10),
        )
        .await
        {
            Ok(identity) => {
                notice!("warp", "registered via relay-to-worker failover");
                return Ok(identity);
            }
            Err(err) => {
                warn!("warp", "relay-to-worker registration failed ({err})");
                last_err = err;
            }
        }
    }

    Err(last_err)
}

pub fn normalize_device_hwid(raw: Option<&str>) -> String {
    if let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = value.to_ascii_lowercase();
        if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return lower;
        }
        return hex::encode(Sha256::digest(value.as_bytes()));
    }
    let mut random_bytes = [0u8; 32];
    use rand::RngCore as _;
    rand::thread_rng().fill_bytes(&mut random_bytes);
    hex::encode(random_bytes)
}

pub fn sign_relay_request(secret: &str, method: &str, path: &str, ts: u64, hwid: &str) -> String {
    let payload = format!("{method}\n{path}\n{ts}\n{hwid}");
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn apply_relay_auth(
    req: reqwest::RequestBuilder,
    relay_auth: Option<(&str, &str)>,
    method: &str,
    path: &str,
) -> reqwest::RequestBuilder {
    let Some((secret, hwid)) = relay_auth else {
        return req;
    };
    let ts = current_unix_secs();
    let sig = sign_relay_request(secret, method, path, ts, hwid);
    req.header("X-Device-Hwid", hwid)
        .header("X-Warp-Ts", ts.to_string())
        .header("X-Warp-Sig", sig)
}

async fn register_against(
    base_url: &str,
    relay_auth: Option<(&str, &str)>,
    connect_timeout: Duration,
    req_timeout: Duration,
) -> Result<Identity, ApiError> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(connect_timeout)
        .timeout(req_timeout)
        .build()?;
    let base = base_url.trim_end_matches('/');

    // Step one: be born as a WireGuard device, because that is the only shape `/reg` accepts.
    let wg_public = super::keys::generate_wireguard_public();
    let reg_path = format!("/{API_VERSION}/reg");
    let reg_req = apply_relay_auth(
        client
            .post(format!("{base}{reg_path}"))
            .json(&RegisterRequest {
                key: wg_public,
                install_id: "",
                fcm_token: "",
                tos: now_as_cloudflare_string(),
                model: "PC",
                serial_number: random_serial(),
                os_version: "",
                key_type: "curve25519",
                tunnel_type: "wireguard",
                locale: "en-US",
            }),
        relay_auth,
        "POST",
        &reg_path,
    );
    let profile: Profile = send("register", reg_req).await?;

    // Step two: swap in the key the tunnel will actually use. Only this response carries the
    // endpoint public key.
    let keys = MasqueKeyPair::generate()?;
    let enroll_path = format!("/{API_VERSION}/reg/{}", profile.id);
    let enroll_req = apply_relay_auth(
        client
            .patch(format!("{base}{enroll_path}"))
            .bearer_auth(&profile.token)
            .json(&EnrollRequest {
                key: keys.public_spki_base64.clone(),
                key_type: "secp256r1",
                tunnel_type: "masque",
                name: "PC",
            }),
        relay_auth,
        "PATCH",
        &enroll_path,
    );
    let enrolled: Profile = send("enroll", enroll_req).await?;

    let peer = enrolled.config.peers.first().ok_or(ApiError::NoPeer)?;
    Ok(Identity {
        device_id: enrolled.id,
        access_token: profile.token,
        license: enrolled.account.license,
        private_key_sec1: keys.private_sec1_base64,
        endpoint_public_key_pem: peer.public_key.clone(),
        assigned_v4: enrolled.config.interface.addresses.v4,
        assigned_v6: enrolled.config.interface.addresses.v6,
        endpoint_h2_v4: ENDPOINT_H2_V4.to_string(),
        endpoint_v4: endpoint_address(&peer.endpoint.v4),
        endpoint_v6: endpoint_address(&peer.endpoint.v6),
    })
}

/// Send one request and decode it, turning a non-200 into an error that names which call failed.
async fn send<T: for<'de> Deserialize<'de>>(
    call: &'static str,
    request: reqwest::RequestBuilder,
) -> Result<T, ApiError> {
    let response = request
        .header("CF-Client-Version", CLIENT_VERSION)
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        return Err(ApiError::Status {
            call,
            status: status.as_u16(),
        });
    }
    Ok(response.json().await?)
}

/// Eight random bytes as hex — the shape the API expects of an Android serial.
fn random_serial() -> String {
    use rand::RngCore as _;
    let mut serial = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut serial);
    hex::encode(serial)
}

/// The timestamp format the API's terms-of-service field is written in: milliseconds and a numeric
/// offset, e.g. `2026-08-31T00:12:34.567+02:00`.
fn now_as_cloudflare_string() -> String {
    chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

/// Base64 with the standard alphabet and padding, which is what every field here is encoded in.
pub(super) fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both forms the API writes the peer endpoint in: a v4 address and a bracketed v6 one, each
    /// with a placeholder port.
    #[test]
    fn the_peer_endpoint_is_read_without_its_port() {
        assert_eq!(endpoint_address("162.159.198.1:0"), "162.159.198.1");
        assert_eq!(endpoint_address("[2606:4700:103::1]:0"), "2606:4700:103::1");
    }

    #[test]
    fn worker_relay_url_derives_from_warp_reg_endpoint() {
        assert_eq!(
            derive_worker_relay_url("https://relay.example.com/warp-reg"),
            Some("https://relay.example.com/warp-reg-worker".to_string())
        );
        assert_eq!(
            derive_worker_relay_url("https://relay.example.com/warp-reg/"),
            Some("https://relay.example.com/warp-reg-worker".to_string())
        );
        assert_eq!(derive_worker_relay_url("https://relay.example.com"), None);
    }

    /// Anything else is left empty, which makes the identity fall back to the known address rather
    /// than dial something half-read.
    #[test]
    fn an_endpoint_that_does_not_parse_is_left_empty() {
        assert_eq!(endpoint_address(""), "");
        assert_eq!(endpoint_address("162.159.198.1"), "");
        assert_eq!(endpoint_address("not an address:0"), "");
    }

    #[test]
    fn normalize_device_hwid_handles_hex_arbitrary_and_empty() {
        let valid_upper = "AABBCCDD".repeat(8);
        assert_eq!(
            normalize_device_hwid(Some(&valid_upper)),
            valid_upper.to_ascii_lowercase()
        );

        let hashed = normalize_device_hwid(Some("desktop-machine-guid-123"));
        assert_eq!(hashed.len(), 64);
        assert!(
            hashed
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(
            hashed,
            normalize_device_hwid(Some("desktop-machine-guid-123"))
        );

        let generated = normalize_device_hwid(None);
        assert_eq!(generated.len(), 64);
        assert!(generated.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn sign_relay_request_produces_lowercase_64_hex() {
        let sig_a = sign_relay_request(
            "secret-key",
            "POST",
            "/v0a4471/reg",
            1796800000,
            &"a".repeat(64),
        );
        let sig_b = sign_relay_request(
            "secret-key",
            "POST",
            "/v0a4471/reg",
            1796800000,
            &"a".repeat(64),
        );
        let sig_other = sign_relay_request(
            "secret-key",
            "PATCH",
            "/v0a4471/reg/dev1",
            1796800000,
            &"a".repeat(64),
        );
        assert_eq!(sig_a.len(), 64);
        assert_eq!(sig_a, sig_b);
        assert_ne!(sig_a, sig_other);
        assert!(
            sig_a
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }
}
