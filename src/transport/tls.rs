//! The TLS session the tunnel runs inside — over TCP for HTTP/2, inside QUIC for HTTP/3.
//!
//! Two things are unusual, both from how WARP proves who is calling:
//!
//! * **The client presents a certificate**, self-signed with the P-256 key registration enrolled.
//!   That enrollment is the whole authentication — the endpoint recognises the key, not a name or a
//!   chain. It is also why this handshake can never look exactly like a browser's.
//! * **The server is not checked against a certificate authority.** Registration told us the public
//!   key the endpoint should present, and comparing that key is a stronger statement than a chain
//!   to a public root — and the only check available for a certificate no authority signed.

use std::sync::{Arc, Mutex, OnceLock};

use p256::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use x509_cert::der::{Decode as _, Encode as _};

use crate::warp::Identity;

/// Maximum number of cached TLS configurations held in memory.
const MAX_CACHED_CONFIGS: usize = 8;

#[derive(PartialEq, Eq)]
struct CacheKey {
    private_key_sec1: String,
    endpoint_public_key_pem: String,
    alpn: Vec<u8>,
}

type ConfigCache = Mutex<Vec<(CacheKey, Arc<rustls::ClientConfig>)>>;

static CONFIG_CACHE: OnceLock<ConfigCache> = OnceLock::new();

#[derive(Debug, thiserror::Error)]
/// Why the session that carries the tunnel could not be built from this identity.
pub enum TlsSetupError {
    #[error("the identity's private key is not a usable P-256 key: {0}")]
    PrivateKey(String),
    #[error("the identity's endpoint public key is not readable: {0}")]
    EndpointKey(String),
    #[error("building the client certificate: {0}")]
    Certificate(String),
    #[error("rustls: {0}")]
    Rustls(#[from] TlsError),
}

/// Build or reuse the client configuration for a MASQUE connection, offering one protocol.
///
/// Each carrier speaks one protocol (`h2` over TCP, `h3` over QUIC). Caching the configuration per
/// identity and ALPN avoids regenerating the P-256 client certificate on every reconnect or
/// carrier probe and preserves the TLS 1.3 session resumption store across connections.
pub fn client_config(
    identity: &Identity,
    alpn: &[u8],
) -> Result<Arc<rustls::ClientConfig>, TlsSetupError> {
    let key = CacheKey {
        private_key_sec1: identity.private_key_sec1.clone(),
        endpoint_public_key_pem: identity.endpoint_public_key_pem.clone(),
        alpn: alpn.to_vec(),
    };
    let cache = CONFIG_CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Some((_, found)) = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(k, _)| *k == key)
    {
        return Ok(Arc::clone(found));
    }

    let (cert_der, key_der) = client_certificate(identity)?;
    let expected = expected_endpoint_spki(identity)?;

    #[allow(deprecated)]
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedKeyVerifier { expected }))
        .with_client_auth_cert(vec![cert_der], key_der)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    let built = Arc::new(config);

    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, existing)) = guard.iter().find(|(k, _)| *k == key) {
        return Ok(Arc::clone(existing));
    }
    if guard.len() >= MAX_CACHED_CONFIGS {
        guard.remove(0);
    }
    guard.push((key, Arc::clone(&built)));
    Ok(built)
}

/// A short-lived self-signed certificate carrying the enrolled key.
///
/// Nothing reads its subject, its validity or its extensions — the endpoint looks at the public
/// key. It is generated per connection rather than stored, because there is nothing in it worth
/// keeping: the key it certifies is already in the identity.
fn client_certificate(
    identity: &Identity,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TlsSetupError> {
    use base64::Engine as _;

    let sec1 = base64::engine::general_purpose::STANDARD
        .decode(&identity.private_key_sec1)
        .map_err(|e| TlsSetupError::PrivateKey(e.to_string()))?;
    let secret = p256::SecretKey::from_sec1_der(&sec1)
        .map_err(|e| TlsSetupError::PrivateKey(e.to_string()))?;

    // rcgen wants PKCS#8; the identity keeps SEC1 so that a file written by either core is
    // readable by the other. Converting here costs one re-encode per connection.
    let pkcs8 = p256::pkcs8::EncodePrivateKey::to_pkcs8_der(&secret)
        .map_err(|e| TlsSetupError::PrivateKey(e.to_string()))?;
    let key_pair = rcgen::KeyPair::try_from(pkcs8.as_bytes())
        .map_err(|e| TlsSetupError::Certificate(e.to_string()))?;
    let params = rcgen::CertificateParams::default();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| TlsSetupError::Certificate(e.to_string()))?;

    Ok((
        cert.der().clone(),
        PrivateKeyDer::try_from(pkcs8.as_bytes().to_vec())
            .map_err(|e| TlsSetupError::PrivateKey(e.to_string()))?,
    ))
}

/// The endpoint's public key as SPKI DER, decoded from the PEM registration handed back.
fn expected_endpoint_spki(identity: &Identity) -> Result<Vec<u8>, TlsSetupError> {
    let key = p256::PublicKey::from_public_key_pem(&identity.endpoint_public_key_pem)
        .map_err(|e| TlsSetupError::EndpointKey(e.to_string()))?;
    Ok(key
        .to_public_key_der()
        .map_err(|e| TlsSetupError::EndpointKey(e.to_string()))?
        .as_bytes()
        .to_vec())
}

/// Accepts exactly one server: the one whose certificate carries the key registration enrolled.
#[derive(Debug)]
struct PinnedKeyVerifier {
    expected: Vec<u8>,
}

impl ServerCertVerifier for PinnedKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let cert = x509_cert::Certificate::from_der(end_entity)
            .map_err(|e| TlsError::General(format!("endpoint certificate: {e}")))?;
        let presented = cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| TlsError::General(format!("endpoint public key: {e}")))?;
        if presented != self.expected {
            // Deliberately not "certificate invalid": nothing is wrong with the certificate, it
            // simply belongs to a different endpoint than the one this identity was enrolled with.
            return Err(TlsError::General(
                "the endpoint presented a different public key than registration enrolled".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        #[allow(deprecated)]
        let algs = &rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        #[allow(deprecated)]
        let algs = &rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warp::keys::MasqueKeyPair;

    fn sample_identity() -> Identity {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let keys = MasqueKeyPair::generate().expect("key pair");
        let peer_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("peer key pair");
        Identity {
            device_id: "test-device".into(),
            access_token: "test-token".into(),
            license: String::new(),
            private_key_sec1: keys.private_sec1_base64,
            endpoint_public_key_pem: peer_key.public_key_pem(),
            assigned_v4: "172.16.0.2".into(),
            assigned_v6: "2606:4700::1".into(),
            endpoint_h2_v4: "162.159.198.2".into(),
            endpoint_v4: "162.159.198.1".into(),
            endpoint_v6: String::new(),
        }
    }

    #[test]
    fn client_config_reuses_the_cached_instance_per_identity_and_alpn() {
        let identity = sample_identity();
        let h3_first = client_config(&identity, b"h3").expect("h3 config");
        let h3_second = client_config(&identity, b"h3").expect("cached h3 config");
        let h2_first = client_config(&identity, b"h2").expect("h2 config");

        assert!(Arc::ptr_eq(&h3_first, &h3_second));
        assert!(!Arc::ptr_eq(&h3_first, &h2_first));
        assert_eq!(h3_first.alpn_protocols, vec![b"h3".to_vec()]);
        assert_eq!(h2_first.alpn_protocols, vec![b"h2".to_vec()]);
    }
}
