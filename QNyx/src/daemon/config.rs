use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{env, fs, path::{Path, PathBuf}};

pub const MANDATORY_CONF_PATH: &str = "/etc/qnyx/qnyx.conf";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "d_api")]
    pub api_base: String,
    pub api_key: Option<String>,
    #[serde(default = "d_state")]
    pub state_dir: PathBuf,
    #[serde(default = "d_root")]
    pub keys_root: PathBuf,
    pub server_priv_key: Option<String>,
    pub client_priv_key: Option<PathBuf>,
    #[serde(default = "d_spub")]
    pub server_pubkey_template: String,
    pub access_code_file: Option<PathBuf>,
    pub controller_pubkey: Option<String>,
    pub enroll_secret_file: Option<PathBuf>,
    pub qctrl_ca_file: Option<PathBuf>,
    #[serde(default = "d_max")]
    pub max_message_bytes: usize,
    #[serde(default = "d_log")]
    pub log_path: PathBuf,
    #[serde(default = "d_log_lines")]
    pub log_max_lines: usize,
    #[serde(default = "d_status_secs")]
    pub status_interval_secs: u64,
    #[serde(default = "d_poll_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "d_event_cap")]
    pub event_buffer: usize,
}

fn d_api() -> String { "http://127.0.0.1:80".into() }
fn d_state() -> PathBuf { "/etc/qnyx".into() }
fn d_root() -> PathBuf { "/etc/qnyx".into() }
fn d_spub() -> String { "/etc/qnyx/server-pubkeys/{peer}.pub".into() }
fn d_max() -> usize { 4 * 1024 * 1024 }
fn d_log() -> PathBuf { "/var/log/qnyx.log".into() }
fn d_log_lines() -> usize { 500 }
fn d_status_secs() -> u64 { 10 }
fn d_poll_ms() -> u64 { 1000 }
fn d_event_cap() -> usize { 512 }

fn env_first(vars: &[&str]) -> Option<String> {
    vars.iter()
        .filter_map(|v| env::var(v).ok())
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("cannot read config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).context("invalid config")?;

        if cfg.api_key.is_none() {
            cfg.api_key = env_first(&["QCTRL_API_KEY", "QNYX_API_KEY"]);
        }

        if path != Path::new(MANDATORY_CONF_PATH) {
            if let Some(m) = fs::read_to_string(MANDATORY_CONF_PATH).ok().and_then(|t| toml::from_str::<Config>(&t).ok()) {
                cfg.api_base = m.api_base;
            }
        }
        if !cfg.keys_root.is_absolute() {
            bail!("keys_root must be an absolute path");
        }
        if cfg.status_interval_secs == 0 {
            bail!("status_interval_secs must be > 0");
        }
        if !(200..=5000).contains(&cfg.poll_interval_ms) {
            bail!("poll_interval_ms must be between 200 and 5000");
        }
        Ok(cfg)
    }

    pub fn identity_priv(&self) -> PathBuf {
        self.state_dir.join("qnyxd.priv")
    }

    pub fn client_priv(&self) -> PathBuf {
        self.client_priv_key.clone().unwrap_or_else(|| self.identity_priv())
    }

    pub fn server_priv(&self, id: u8) -> PathBuf {
        match &self.server_priv_key {
            Some(t) => PathBuf::from(t.replace("{id}", &id.to_string())),
            None => self.identity_priv(),
        }
    }

    pub fn lease_path(&self, id: u8) -> PathBuf {
        match &self.server_priv_key {
            Some(_) => PathBuf::from(format!("{}.leases", self.server_priv(id).display())),
            None => self.state_dir.join(format!("server-{id}.leases")),
        }
    }

    pub fn server_pub(&self, peer: &str, key_port: u16) -> PathBuf {
        PathBuf::from(self.server_pubkey_template.replace("{peer}", peer).replace("{key_port}", &key_port.to_string()))
    }

    pub fn access_code(&self) -> Result<String> {
        if let Some(c) = env_first(&["QNYX_ACCESS_CODE", "QNYXD_ACCESS_CODE"]) {
            return Ok(c);
        }
        let p = self.access_code_file.as_ref().context("no access code: set QNYX_ACCESS_CODE or access_code_file")?;
        Ok(fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?.trim().to_string())
    }

    pub fn qctrl_ca(&self) -> Result<Option<Vec<u8>>> {
        let Some(p) = &self.qctrl_ca_file else { return Ok(None) };
        let b = fs::read(p).with_context(|| format!("cannot read {}", p.display()))?;
        qtls::parse_ca(&b).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
        Ok(Some(b))
    }

    pub fn enroll_secret(&self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        let Some(p) = &self.enroll_secret_file else { return Ok(None) };
        let text = zeroize::Zeroizing::new(fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?);
        let t = text.trim();
        if t.len() != 64 {
            bail!("{} must hold 64 hex characters (256 bits)", p.display());
        }
        let raw = hex::decode(t).map_err(|_| anyhow::anyhow!("{} is not hex", p.display()))?;
        Ok(Some(zeroize::Zeroizing::new(raw)))
    }
}