
pub mod kx;
pub mod pki;
pub mod sign;
mod suite;
#[cfg(feature = "server")]
pub mod server;

pub use suite::TLS13_AES_256_GCM_SHA384;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom, WebPkiSupportedAlgorithms};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, NamedGroup, RootCertStore, SignatureScheme};
use std::sync::Arc;

#[derive(Debug)]
struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
    }
}

static OS_RANDOM: OsRandom = OsRandom;

pub static ML_DSA_ONLY: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&sign::MlDsa87Verify],
    mapping: &[(SignatureScheme::ML_DSA_87, &[&sign::MlDsa87Verify])],
};

pub fn client_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx::MLKEM1024],
        signature_verification_algorithms: ML_DSA_ONLY,
        secure_random: &OS_RANDOM,
        key_provider: sign::KEY_PROVIDER,
    }
}

#[cfg(feature = "server")]
pub fn server_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx::MLKEM1024, kx::X25519MLKEM768, kx::X25519, kx::SECP256R1],
        signature_verification_algorithms: ML_DSA_ONLY,
        secure_random: &OS_RANDOM,
        key_provider: sign::KEY_PROVIDER,
    }
}

pub fn is_post_quantum(group: Option<NamedGroup>) -> bool {
    group == Some(NamedGroup::MLKEM1024)
}

pub fn parse_ca(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        CertificateDer::pem_slice_iter(bytes).collect::<Result<_, _>>().map_err(|e| format!("CA file is not valid PEM: {e}"))?
    } else {
        vec![CertificateDer::from(bytes.to_vec())]
    };
    if certs.is_empty() {
        return Err("no certificate in the CA file".into());
    }
    for c in &certs {
        match pki::parse_certificate(c) {
            Some(p) if p.is_ca => {}
            Some(_) => return Err("the pinned certificate is not a CA certificate".into()),
            None => return Err("the pinned CA must be an ML-DSA-87 certificate".into()),
        }
    }
    Ok(certs)
}

pub fn ca_fingerprint(bytes: &[u8]) -> Option<String> {
    parse_ca(bytes).ok().and_then(|c| c.first().map(|c| pki::sha256_hex(c)))
}

pub fn client_config(ca: &[u8]) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for c in parse_ca(ca)? {
        roots.add(c).map_err(|e| format!("CA certificate rejected: {e}"))?;
    }
    let provider = Arc::new(client_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("cannot build the certificate verifier: {e}"))?;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

pub fn client_provider_arc() -> Arc<CryptoProvider> {
    Arc::new(client_provider())
}

