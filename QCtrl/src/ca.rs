
use qtls::{pki, sign::MlDsa87Key};
use std::{fs, io::Write, net::IpAddr, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, path::{Path, PathBuf}};

const DAY: u64 = 86400;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn usage() -> String {
    "usage:\n  qctrl ca init  <ca-dir> --name <dns>[,<dns>…] [--days 7300]\n  qctrl ca issue <ca-dir> --name <dns>[,<dns>…] [--ip <addr>]… [--days 365] --out <path-prefix>\n  qctrl ca show  <certificate.pem>".into()
}

struct Opts {
    names: Vec<String>,
    ips: Vec<IpAddr>,
    days: Option<u64>,
    out: Option<PathBuf>,
}

fn opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { names: vec![], ips: vec![], days: None, out: None };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--name" => o.names.extend(val()?.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())),
            "--ip" => o.ips.push(val()?.parse().map_err(|e| format!("--ip: {e}"))?),
            "--days" => o.days = Some(val()?.parse().map_err(|e| format!("--days: {e}"))?),
            "--out" => o.out = Some(PathBuf::from(val()?)),
            other => return Err(format!("unknown option {other}\n{}", usage())),
        }
    }
    for n in &o.names {
        if n.starts_with('.') || n.contains("..") || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
            return Err(format!("invalid DNS name {n:?}"));
        }
    }
    Ok(o)
}

fn write_file(p: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let tmp = p.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
}

fn new_seed() -> Result<[u8; 32], String> {
    let mut s = [0u8; 32];
    getrandom::fill(&mut s).map_err(|e| format!("OS RNG failed: {e}"))?;
    Ok(s)
}

fn load_ca(dir: &Path) -> Result<(MlDsa87Key, Vec<u8>), String> {
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let cert = CertificateDer::from_pem_file(dir.join("ca.pem")).map_err(|e| format!("{}/ca.pem: {e}", dir.display()))?;
    let key = PrivateKeyDer::from_pem_file(dir.join("ca.key")).map_err(|e| format!("{}/ca.key: {e}", dir.display()))?;
    let PrivateKeyDer::Pkcs8(k) = key else { return Err("ca.key must be PKCS#8".into()) };
    let seed = pki::mldsa87_seed_from_pkcs8(k.secret_pkcs8_der()).ok_or("ca.key is not an ML-DSA-87 key")?;
    Ok((MlDsa87Key::from_seed(&seed), cert.to_vec()))
}

pub fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("init") => {
            let dir = PathBuf::from(args.get(1).ok_or_else(usage)?);
            let o = opts(&args[2..])?;
            if o.names.is_empty() {
                return Err("--name is required: the CA is name-constrained to the QCtrl host names it may vouch for".into());
            }
            if dir.join("ca.key").exists() {
                return Err(format!("{}/ca.key already exists; refusing to overwrite a CA", dir.display()));
            }
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(|e| e.to_string())?;
            let seed = new_seed()?;
            let key = MlDsa87Key::from_seed(&seed);
            let days = o.days.unwrap_or(7300);
            let cert = pki::ca_certificate(&key, "CrosLink QCtrl CA", &o.names, now() - 300, now() + days * DAY)?;
            write_file(&dir.join("ca.key"), pki::pem("PRIVATE KEY", &pki::mldsa87_pkcs8(&seed)).as_bytes(), 0o600)?;
            write_file(&dir.join("ca.pem"), pki::pem("CERTIFICATE", &cert).as_bytes(), 0o644)?;
            println!(
                "CA created in {}\n  certificate: ca.pem (pin this in QCore: resources/qctrl-ca.pem)\n  private key: ca.key (keep offline)\n  valid for:   {days} days, only for {:?}\n  fingerprint: {}",
                dir.display(), o.names, pki::sha256_hex(&cert)
            );
            Ok(())
        }
        Some("issue") => {
            let dir = PathBuf::from(args.get(1).ok_or_else(usage)?);
            let o = opts(&args[2..])?;
            let out = o.out.clone().ok_or("--out <path-prefix> is required (writes <prefix>.pem and <prefix>.key)")?;
            let (ca_key, ca_cert) = load_ca(&dir)?;
            let seed = new_seed()?;
            let leaf_key = MlDsa87Key::from_seed(&seed);
            let days = o.days.unwrap_or(365);
            let leaf = pki::leaf_certificate(&ca_key, &ca_cert, &leaf_key.public_key_raw(), &o.names, &o.ips, now() - 300, now() + days * DAY)?;
            let (cert_path, key_path) = (out.with_extension("pem"), out.with_extension("key"));
            if let Some(p) = cert_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(|e| e.to_string())?;
            }
            write_file(&key_path, pki::pem("PRIVATE KEY", &pki::mldsa87_pkcs8(&seed)).as_bytes(), 0o600)?;
            write_file(&cert_path, pki::pem("CERTIFICATE", &leaf).as_bytes(), 0o644)?;
            println!(
                "Issued {} (valid {days} days) and {}\nSet QCTRL_TLS_CERT={} QCTRL_TLS_KEY={}; a running QCtrl picks up a re-issued pair within a minute.",
                cert_path.display(), key_path.display(), cert_path.display(), key_path.display()
            );
            Ok(())
        }
        Some("show") => {
            let p = PathBuf::from(args.get(1).ok_or_else(usage)?);
            let bytes = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let der = qtls::parse_ca(&bytes).ok().and_then(|c| c.into_iter().next()).map(|c| c.to_vec());
            match der {
                Some(d) => println!("ML-DSA-87 CA certificate\n  fingerprint: {}", pki::sha256_hex(&d)),
                None => println!("not an ML-DSA-87 CA certificate"),
            }
            Ok(())
        }
        _ => Err(usage()),
    }
}
