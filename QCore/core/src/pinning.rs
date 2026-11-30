
use std::sync::RwLock;

static CA: RwLock<Option<Vec<u8>>> = RwLock::new(None);

pub fn set_qctrl_ca(bytes: Vec<u8>) -> Result<String, String> {
    qtls::parse_ca(&bytes)?;
    let fp = qtls::ca_fingerprint(&bytes).unwrap_or_default();
    *CA.write().unwrap_or_else(|e| e.into_inner()) = Some(bytes);
    Ok(fp)
}

pub fn qctrl_ca() -> Option<Vec<u8>> {
    CA.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn qctrl_ca_pem() -> Option<String> {
    let b = qctrl_ca()?;
    if b.windows(10).any(|w| w == b"-----BEGIN") {
        return String::from_utf8(b).ok();
    }
    Some(qtls::pki::pem("CERTIFICATE", &b))
}

pub fn client_tls() -> anyhow::Result<rustls::ClientConfig> {
    let ca = qctrl_ca().ok_or_else(|| anyhow::anyhow!("This QCore build has no QCtrl CA (resources/qctrl-ca.pem), so it cannot verify the control plane."))?;
    qtls::client_config(&ca).map_err(|e| anyhow::anyhow!("QCtrl CA: {e}"))
}



pub fn ensure_default_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = qtls::client_provider().install_default();
    });
}
