
use crate::sign::{EcdsaKey, MlDsa87Key};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SignatureScheme};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub struct CertFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl CertFiles {
    fn stamp(&self) -> Option<(SystemTime, SystemTime)> {
        Some((std::fs::metadata(&self.cert).ok()?.modified().ok()?, std::fs::metadata(&self.key).ok()?.modified().ok()?))
    }
}

fn read_chain(p: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", p.display()));
    }
    Ok(chain)
}

fn read_key(p: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(p).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn load_pq(f: &CertFiles) -> Result<CertifiedKey, String> {
    let chain = read_chain(&f.cert)?;
    let key = read_key(&f.key)?;
    let PrivateKeyDer::Pkcs8(k) = &key else { return Err(format!("{}: expected a PKCS#8 ML-DSA-87 key", f.key.display())) };
    let seed = crate::pki::mldsa87_seed_from_pkcs8(k.secret_pkcs8_der()).ok_or_else(|| format!("{}: not an ML-DSA-87 key", f.key.display()))?;
    let signer = MlDsa87Key::from_seed(&seed);
    let leaf = crate::pki::parse_certificate(&chain[0]).ok_or_else(|| format!("{}: the first certificate is not ML-DSA-87", f.cert.display()))?;
    if leaf.public_key != signer.public_key_raw() {
        return Err(format!("{} does not match {}", f.key.display(), f.cert.display()));
    }
    Ok(CertifiedKey::new(chain, Arc::new(signer)))
}

pub fn load_web(f: &CertFiles) -> Result<CertifiedKey, String> {
    let chain = read_chain(&f.cert)?;
    let key = EcdsaKey::from_der(&read_key(&f.key)?).map_err(|e| format!("{}: {e}", f.key.display()))?;
    Ok(CertifiedKey::new(chain, Arc::new(key)))
}

struct Slot {
    files: CertFiles,
    stamp: Option<(SystemTime, SystemTime)>,
    key: Arc<CertifiedKey>,
}

#[derive(Default)]
struct Slots {
    pq: Option<Slot>,
    web: Option<Slot>,
}

#[derive(Default)]
pub struct Resolver {
    slots: RwLock<Slots>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("qtls::server::Resolver")
    }
}

impl Resolver {
    pub fn new(pq: CertFiles, web: Option<CertFiles>) -> Result<Self, String> {
        let r = Resolver::default();
        {
            let mut s = r.slots.write().unwrap();
            s.pq = Some(Slot { stamp: pq.stamp(), key: Arc::new(load_pq(&pq)?), files: pq });
            if let Some(w) = web {
                s.web = Some(Slot { stamp: w.stamp(), key: Arc::new(load_web(&w)?), files: w });
            }
        }
        Ok(r)
    }

    pub fn has_web(&self) -> bool {
        self.slots.read().unwrap().web.is_some()
    }

    pub fn reload_if_changed(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut guard = self.slots.write().unwrap();
        let s = &mut *guard;
        for (what, slot, pq) in [("pq", s.pq.as_mut(), true), ("web", s.web.as_mut(), false)] {
            let Some(slot) = slot else { continue };
            let now = slot.files.stamp();
            if now.is_none() || now == slot.stamp {
                continue;
            }
            match if pq { load_pq(&slot.files) } else { load_web(&slot.files) } {
                Ok(k) => {
                    slot.key = Arc::new(k);
                    slot.stamp = now;
                    out.push(format!("tls_cert_reloaded which={what} cert={}", slot.files.cert.display()));
                }
                Err(e) => out.push(format!("tls_cert_reload_failed which={what} error={e} (keeping the previous certificate)")),
            }
        }
        out
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let s = self.slots.read().ok()?;
        if hello.signature_schemes().contains(&SignatureScheme::ML_DSA_87) {
            return s.pq.as_ref().map(|x| x.key.clone());
        }
        s.web.as_ref().map(|x| x.key.clone())
    }
}

pub fn server_config(resolver: Arc<Resolver>) -> Result<ServerConfig, String> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(crate::server_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.max_early_data_size = 0;
    Ok(cfg)
}
