
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"QNYXENR1";
pub const FORMAT: &str = "qnyx-enroll-v1";
const TRAILER: usize = 12;
const MAX_PAYLOAD: usize = 64 * 1024;
const ML_DSA_87_PUB_SIZE: usize = 2592;

const BINARY_DST: &str = "/bin/qnyx";
const CONFIG_DIR: &str = "/etc/qnyx";
const SERVICE_FILE: &str = "/etc/systemd/system/qnyx.service";
const SERVICE: &str = "qnyx.service";
const LOG_FILE: &str = "/var/log/qnyx.log";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub format: String,
    pub device: String,
    pub api_base: String,
    pub api_key: String,
    pub access_code: String,
    pub controller_pubkey: String,
    pub enroll_secret: String,
    pub qctrl_ca_pem: String,
    #[serde(default)]
    pub created_unix: u64,
}

impl Drop for Payload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.api_key.zeroize();
        self.access_code.zeroize();
        self.enroll_secret.zeroize();
    }
}

fn safe_toml(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Payload {
    pub fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            bail!("unsupported installer payload format {:?} (this binary understands {FORMAT})", self.format);
        }
        if self.device.is_empty() || self.device.chars().count() > 48 || self.device.chars().any(char::is_control) {
            bail!("installer payload has an invalid device name");
        }
        let base = self.api_base.to_ascii_lowercase();
        if !base.starts_with("https://") || !safe_toml(&self.api_base) {
            bail!("installer payload api_base must be an https:// URL");
        }
        if !safe_toml(&self.api_key) || self.api_key.len() > 256 {
            bail!("installer payload has an invalid API key");
        }
        if !is_hex(&self.access_code, 32) {
            bail!("installer payload pairing key must be 32 hex characters (128 bits)");
        }
        if !is_hex(&self.enroll_secret, 64) {
            bail!("installer payload enrollment secret must be 64 hex characters (256 bits)");
        }
        let pk = B64.decode(self.controller_pubkey.trim()).context("controller_pubkey is not base64")?;
        if pk.len() != ML_DSA_87_PUB_SIZE {
            bail!("controller_pubkey is {} bytes, expected {ML_DSA_87_PUB_SIZE} (ML-DSA-87)", pk.len());
        }
        qtls::parse_ca(self.qctrl_ca_pem.as_bytes()).map_err(|e| anyhow::anyhow!("installer payload qctrl_ca_pem: {e}"))?;
        Ok(())
    }

    pub fn qctrl_ca_fingerprint(&self) -> String {
        qtls::ca_fingerprint(self.qctrl_ca_pem.as_bytes()).unwrap_or_default()
    }

    pub fn controller_fingerprint(&self) -> String {
        hex::encode(Sha256::digest(B64.decode(self.controller_pubkey.trim()).unwrap_or_default()))
    }
}

pub struct Embedded {
    pub payload: Payload,
    pub binary_len: u64,
}

pub fn read_from(f: &mut (impl Read + Seek)) -> Result<Option<Embedded>> {
    let total = f.seek(SeekFrom::End(0))?;
    if total < TRAILER as u64 {
        return Ok(None);
    }
    f.seek(SeekFrom::End(-(TRAILER as i64)))?;
    let mut t = [0u8; TRAILER];
    f.read_exact(&mut t)?;
    if &t[4..] != MAGIC {
        return Ok(None);
    }
    let len = u32::from_le_bytes([t[0], t[1], t[2], t[3]]) as usize;
    if len == 0 || len > MAX_PAYLOAD || (len + TRAILER) as u64 > total {
        bail!("installer trailer is corrupt (payload length {len})");
    }
    let binary_len = total - (len + TRAILER) as u64;
    f.seek(SeekFrom::Start(binary_len))?;
    let mut raw = Zeroizing::new(vec![0u8; len]);
    f.read_exact(&mut raw)?;
    let payload: Payload = serde_json::from_slice(&raw).context("installer payload is not valid JSON")?;
    payload.validate()?;
    Ok(Some(Embedded { payload, binary_len }))
}

pub fn embedded() -> Result<Option<Embedded>> {
    let exe = std::env::current_exe().context("cannot locate the running executable")?;
    let mut f = fs::File::open(&exe).with_context(|| format!("cannot open {}", exe.display()))?;
    read_from(&mut f)
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_file_name(format!(".{}.tmp", path.file_name().and_then(|s| s.to_str()).unwrap_or("qnyx")));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("cannot install {}", path.display()))?;
    Ok(())
}

fn systemctl(args: &[&str]) -> Result<bool> {
    Ok(Command::new("systemctl").args(args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status().context("cannot run systemctl")?.success())
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub struct Layout {
    pub binary: PathBuf,
    pub config_dir: PathBuf,
    pub service_file: Option<PathBuf>,
}

impl Layout {
    fn system() -> Self {
        Layout { binary: BINARY_DST.into(), config_dir: CONFIG_DIR.into(), service_file: Some(SERVICE_FILE.into()) }
    }
}

pub fn config_text(p: &Payload, dir: &Path) -> String {
    format!(
        "# QNyx Mesh Node Configuration\n\
         # Generated by the installer for device \"{device}\" (controller fingerprint {fp}).\n\
         api_key = \"{key}\"\n\
         api_base = \"{base}\"\n\
         state_dir = \"{dir}\"\n\
         keys_root = \"{dir}\"\n\
         access_code_file = \"{dir}/access-code\"\n\
         enroll_secret_file = \"{dir}/enroll-secret\"\n\
         qctrl_ca_file = \"{dir}/qctrl-ca.pem\"\n\
         controller_pubkey = \"{ctl}\"\n",
        device = p.device.replace(['"', '\\'], "_"),
        fp = p.controller_fingerprint(),
        key = p.api_key,
        base = p.api_base,
        dir = dir.display(),
        ctl = p.controller_pubkey.trim(),
    )
}

fn unit_text(binary: &Path, dir: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Xaoc Industries QNyx Post-Quantum Mesh Daemon\n\
         Documentation=https://xaoc.industries\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin}\n\
         Restart=always\n\
         RestartSec=2\n\
         LimitNOFILE=1048576\n\
         LimitMEMLOCK=infinity\n\
         \n\
         AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n\
         \n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         ReadWritePaths={dir} {log}\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        bin = binary.display(),
        dir = dir.display(),
        log = LOG_FILE,
    )
}

fn existing_pin(dir: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("controller.json")).ok()?).ok()?;
    v["pubkey"].as_str().map(|s| s.trim().to_string())
}

fn pin_conflict(dir: &Path, p: &Payload, force: bool) -> Result<bool> {
    match existing_pin(dir) {
        Some(pin) if pin != p.controller_pubkey.trim() => {
            if !force {
                bail!(
                    "{} is already pinned to a different controller. Re-run with --force to replace that pin with \
                     the controller that built this installer (fingerprint {}). This is a security-sensitive identity change.",
                    dir.display(),
                    p.controller_fingerprint()
                );
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub fn write_files(exe: &Path, e: &Embedded, l: &Layout, force: bool, exec: bool) -> Result<Vec<String>> {
    let p = &e.payload;
    let mut notes = Vec::new();
    let dir = &l.config_dir;

    if pin_conflict(dir, p, force)? {
        fs::remove_file(dir.join("controller.json"))?;
        let _ = fs::remove_file(dir.join("desired.json"));
        notes.push("removed the previous controller pin and its desired state (--force)".into());
    }

    let mut src = fs::File::open(exe).with_context(|| format!("cannot open {}", exe.display()))?;
    let mut bin = Vec::with_capacity(e.binary_len as usize);
    (&mut src).take(e.binary_len).read_to_end(&mut bin)?;
    if bin.len() as u64 != e.binary_len || !bin.starts_with(b"\x7fELF") {
        bail!("the installer does not contain a valid QNyx binary");
    }
    if let Some(parent) = l.binary.parent() {
        fs::create_dir_all(parent)?;
    }
    write_atomic(&l.binary, &bin, 0o700)?;

    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let old_code = fs::read_to_string(dir.join("access-code")).ok().map(|s| s.trim().to_ascii_lowercase());
    if old_code.as_deref().is_some_and(|c| c != p.access_code.to_ascii_lowercase()) {
        notes.push("replaced the previous pairing key with this installer's".into());
    }
    write_atomic(&dir.join("access-code"), format!("{}\n", p.access_code.to_ascii_lowercase()).as_bytes(), 0o600)?;
    write_atomic(&dir.join("enroll-secret"), format!("{}\n", p.enroll_secret.to_ascii_lowercase()).as_bytes(), 0o600)?;
    write_atomic(&dir.join("qctrl-ca.pem"), p.qctrl_ca_pem.as_bytes(), 0o644)?;
    write_atomic(&dir.join("qnyx.conf"), config_text(p, dir).as_bytes(), 0o600)?;
    let flag = dir.join("exec");
    if exec {
        write_atomic(&flag, b"1", 0o600)?;
        notes.push(format!("remote shell enabled: wrote {} (--exec)", flag.display()));
    } else if fs::symlink_metadata(&flag).is_ok() {
        fs::remove_file(&flag).with_context(|| format!("cannot remove {}", flag.display()))?;
        notes.push(format!("remote shell disabled: removed {} (re-run with --exec to keep it)", flag.display()));
    }
    if let Some(unit) = &l.service_file {
        write_atomic(unit, unit_text(&l.binary, dir).as_bytes(), 0o644)?;
        if l.binary == Path::new(BINARY_DST) {
            fs::OpenOptions::new().create(true).append(true).mode(0o600).open(LOG_FILE)
                .with_context(|| format!("cannot create {LOG_FILE}"))?;
        }
    }
    Ok(notes)
}

fn summary(p: &Payload) -> String {
    format!(
        "  Device:                 {}\n  Control plane:          {}\n  Controller fingerprint: {}\n  QCtrl CA fingerprint:   {}\n",
        p.device,
        p.api_base,
        p.controller_fingerprint(),
        p.qctrl_ca_fingerprint()
    )
}

fn help(p: &Payload) {
    println!(
        "QNyx {} installer for device \"{}\"\n\n\
         Usage:\n  sudo {exe}                 Install QNyx and start it (pinned to the controller below).\n  \
         sudo {exe} --force         Install over an agent pinned to another controller.\n  \
         sudo {exe} --no-service    Install the files only; do not create or start the systemd unit.\n  \
         sudo {exe} --exec          Also allow the controller to run shell commands as root on this host.\n  \
         sudo {exe} --uninstall     Stop and remove QNyx.\n  \
         {exe} --show               Show what this installer contains (no root needed).\n\n{}",
        env!("CARGO_PKG_VERSION"),
        p.device,
        summary(p),
        exe = std::env::args().next().unwrap_or_else(|| "./qnyx-install".into()),
    );
}

pub fn uninstall() -> Result<()> {
    if !is_root() {
        bail!("must be run as root (use sudo)");
    }
    let _ = systemctl(&["stop", SERVICE]);
    let _ = systemctl(&["disable", SERVICE]);
    let _ = fs::remove_file(SERVICE_FILE);
    let _ = systemctl(&["daemon-reload"]);
    let _ = systemctl(&["reset-failed"]);
    let _ = fs::remove_file(BINARY_DST);
    if Path::new(CONFIG_DIR).exists() {
        fs::remove_dir_all(CONFIG_DIR).with_context(|| format!("cannot remove {CONFIG_DIR}"))?;
    }
    println!("QNyx uninstalled successfully.");
    Ok(())
}

pub fn run(e: Embedded, args: &[String]) -> Result<()> {
    let (mut force, mut no_service, mut exec) = (false, false, false);
    for a in args {
        match a.as_str() {
            "install" => {}
            "--force" => force = true,
            "--no-service" => no_service = true,
            "--exec" => exec = true,
            "--uninstall" | "uninstall" => return uninstall(),
            "--show" | "--dry-run" => {
                print!("QNyx {} installer\n{}", env!("CARGO_PKG_VERSION"), summary(&e.payload));
                println!("  Plain binary:           {} bytes", e.binary_len);
                return Ok(());
            }
            "-h" | "--help" => {
                help(&e.payload);
                return Ok(());
            }
            other => {
                help(&e.payload);
                bail!("unknown option {other}");
            }
        }
    }
    if !is_root() {
        bail!("must be run as root (use sudo)");
    }
    let has_systemd = Path::new("/run/systemd/system").exists();
    if !no_service && !has_systemd {
        bail!("systemd is not running on this host; re-run with --no-service and start {BINARY_DST} with your own supervisor");
    }
    let mut layout = Layout::system();
    if no_service {
        layout.service_file = None;
    }
    pin_conflict(&layout.config_dir, &e.payload, force)?;
    if !no_service {
        let _ = systemctl(&["stop", SERVICE]);
    }
    let exe = std::env::current_exe().context("cannot locate the running executable")?;
    let notes = write_files(&exe, &e, &layout, force, exec)?;
    if !no_service {
        systemctl(&["daemon-reload"])?;
        if !systemctl(&["enable", "--now", SERVICE])? {
            bail!("systemctl enable --now {SERVICE} failed; see journalctl -u {SERVICE}");
        }
    }
    for n in notes {
        println!("Note: {n}");
    }
    println!(
        "QNyx installed successfully{}.\n\n{}  Remote shell:           {}\n\n\
         This agent accepts only the controller above. QCore is already waiting for it and will show the device\n\
         as connected within a few seconds. Compare the controller fingerprint with QCore's Settings page.",
        if no_service { " (files only; start /bin/qnyx yourself)" } else { "" },
        summary(&e.payload),
        if exec { "enabled (/etc/qnyx/exec)" } else { "disabled" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn payload_json() -> String {
        serde_json::json!({
            "format": FORMAT, "device": "edge-1", "api_base": "https://xaocindustries.com:8080",
            "api_key": "K".repeat(88), "access_code": "0123456789abcdef0123456789abcdef",
            "controller_pubkey": B64.encode([7u8; ML_DSA_87_PUB_SIZE]), "enroll_secret": "ab".repeat(32), "created_unix": 1,
            "qctrl_ca_pem": test_ca(),
        }).to_string()
    }

    fn test_ca() -> String {
        let k = qtls::sign::MlDsa87Key::from_seed(&[4u8; 32]);
        qtls::pki::pem("CERTIFICATE", &qtls::pki::ca_certificate(&k, "Test CA", &["xaocindustries.com".into()], 0, 4_000_000_000).unwrap())
    }

    fn with_trailer(bin: &[u8], payload: &str) -> Vec<u8> {
        let mut v = bin.to_vec();
        v.extend_from_slice(payload.as_bytes());
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        v.extend_from_slice(MAGIC);
        v
    }

    #[test]
    fn plain_binary_has_no_payload() {
        assert!(read_from(&mut Cursor::new(b"\x7fELF plain".to_vec())).unwrap().is_none());
        assert!(read_from(&mut Cursor::new(Vec::new())).unwrap().is_none());
    }

    #[test]
    fn trailer_round_trip() {
        let bin = b"\x7fELF-binary-bytes";
        let e = read_from(&mut Cursor::new(with_trailer(bin, &payload_json()))).unwrap().unwrap();
        assert_eq!(e.binary_len, bin.len() as u64);
        assert_eq!(e.payload.device, "edge-1");
        assert_eq!(e.payload.controller_fingerprint(), hex::encode(Sha256::digest([7u8; ML_DSA_87_PUB_SIZE])));
    }

    #[test]
    fn corrupt_or_invalid_payloads_are_refused() {
        let mut bad_len = with_trailer(b"\x7fELF", &payload_json());
        let n = bad_len.len();
        bad_len[n - 12..n - 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_from(&mut Cursor::new(bad_len)).is_err());
        let mut v: serde_json::Value = serde_json::from_str(&payload_json()).unwrap();
        v["controller_pubkey"] = serde_json::json!(B64.encode([1u8; 32]));
        assert!(read_from(&mut Cursor::new(with_trailer(b"\x7fELF", &v.to_string()))).is_err(), "short controller key");
        let mut v: serde_json::Value = serde_json::from_str(&payload_json()).unwrap();
        v["api_base"] = serde_json::json!("http://evil.example");
        assert!(read_from(&mut Cursor::new(with_trailer(b"\x7fELF", &v.to_string()))).is_err(), "plain http");
        let mut v: serde_json::Value = serde_json::from_str(&payload_json()).unwrap();
        v["api_key"] = serde_json::json!("abc\"\ninjected = 1");
        assert!(read_from(&mut Cursor::new(with_trailer(b"\x7fELF", &v.to_string()))).is_err(), "TOML injection");
        let mut v: serde_json::Value = serde_json::from_str(&payload_json()).unwrap();
        v["qctrl_ca_pem"] = serde_json::json!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        assert!(read_from(&mut Cursor::new(with_trailer(b"\x7fELF", &v.to_string()))).is_err(), "bad CA");
        let mut v: serde_json::Value = serde_json::from_str(&payload_json()).unwrap();
        v["extra"] = serde_json::json!(1);
        assert!(read_from(&mut Cursor::new(with_trailer(b"\x7fELF", &v.to_string()))).is_err(), "unknown field");
    }

    #[test]
    fn files_are_written_with_the_trailer_removed_and_pins_respected() {
        let tmp = std::env::temp_dir().join(format!("qnyx-inst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let bin = b"\x7fELF-binary-bytes".to_vec();
        let exe = tmp.join("installer");
        fs::write(&exe, with_trailer(&bin, &payload_json())).unwrap();
        let e = read_from(&mut fs::File::open(&exe).unwrap()).unwrap().unwrap();
        let l = Layout { binary: tmp.join("bin/qnyx"), config_dir: tmp.join("etc"), service_file: Some(tmp.join("qnyx.service")) };
        write_files(&exe, &e, &l, false, false).unwrap();
        assert!(fs::symlink_metadata(l.config_dir.join("exec")).is_err(), "no exec file without --exec");
        assert_eq!(fs::read(&l.binary).unwrap(), bin);
        assert_eq!(fs::metadata(&l.binary).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(qtls::parse_ca(&fs::read(l.config_dir.join("qctrl-ca.pem")).unwrap()).is_ok());
        for f in ["access-code", "enroll-secret", "qnyx.conf"] {
            assert_eq!(fs::metadata(l.config_dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
        }
        let conf = fs::read_to_string(l.config_dir.join("qnyx.conf")).unwrap();
        let cfg = crate::daemon::config_for_test(&l.config_dir.join("qnyx.conf")).unwrap();
        assert!(conf.contains("controller_pubkey = \""));
        assert_eq!(cfg.0, "0123456789abcdef0123456789abcdef");
        assert_eq!(cfg.1.as_deref(), Some(&[0xabu8; 32][..]));
        assert_eq!(fs::read_to_string(l.config_dir.join("access-code")).unwrap().trim(), "0123456789abcdef0123456789abcdef");

        fs::write(l.config_dir.join("controller.json"), serde_json::json!({ "pubkey": B64.encode([9u8; ML_DSA_87_PUB_SIZE]), "last_seq": 4 }).to_string()).unwrap();
        assert!(write_files(&exe, &e, &l, false, false).is_err(), "a different pinned controller needs --force");
        write_files(&exe, &e, &l, true, false).unwrap();
        assert!(!l.config_dir.join("controller.json").exists());
        fs::write(l.config_dir.join("controller.json"), serde_json::json!({ "pubkey": B64.encode([7u8; ML_DSA_87_PUB_SIZE]), "last_seq": 4 }).to_string()).unwrap();
        write_files(&exe, &e, &l, false, false).expect("same controller re-install keeps the pin");
        assert!(l.config_dir.join("controller.json").exists());

        let flag = l.config_dir.join("exec");
        write_files(&exe, &e, &l, false, true).unwrap();
        assert_eq!(fs::read(&flag).unwrap(), b"1");
        assert_eq!(fs::metadata(&flag).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(crate::daemon::exec_flag_problem_for_test(&flag).is_none(), "the agent accepts the file the installer writes");
        write_files(&exe, &e, &l, false, false).unwrap();
        assert!(fs::symlink_metadata(&flag).is_err(), "re-install without --exec removes it");
        let _ = fs::remove_dir_all(&tmp);
    }
}
