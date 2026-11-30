use qcore_core::{fleet::{destroy_room, valid_enroll_secret, valid_pairing_key, RoomRemoval}, installer, AckInfo, Activity, BoardConfig, BoardSnapshot, Command, ControllerIdentity, Fleet, FleetEvent, FleetHandle};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::Arc,
};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

const DEFAULT_API_BASE: &str = "https://xaocindustries.com:8080";

static API_BASE: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

fn api_base() -> String {
    let b = API_BASE.read().unwrap_or_else(|e| e.into_inner());
    if b.is_empty() { DEFAULT_API_BASE.to_string() } else { b.clone() }
}

fn base_path(dir: &PathBuf) -> PathBuf {
    dir.join("qctrl_address.txt")
}

fn normalize_api_base(raw: &str) -> Result<String, String> {
    let t = raw.trim().trim_end_matches('/');
    if t.is_empty() {
        return Err("Enter the QCtrl address, e.g. xaocindustries.com:8080".into());
    }
    let lower = t.to_ascii_lowercase();
    let (scheme, rest) = if let Some(r) = lower.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        ("http", r)
    } else if lower.contains("://") {
        return Err("The QCtrl address must use https://".into());
    } else {
        ("https", lower.as_str())
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return Err("Enter only the host and port of QCtrl, e.g. xaocindustries.com:8080 (no path)".into());
    }
    let (host, port) = if let Some(h) = rest.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or("Malformed IPv6 address")?;
        (h.to_string(), p.strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (rest.to_string(), None),
        }
    };
    if let Some(p) = port {
        p.parse::<u16>().ok().filter(|p| *p > 0).ok_or("The port must be a number from 1 to 65535")?;
    }
    let ip = host.parse::<std::net::IpAddr>().ok();
    if ip.is_none() && (host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') || host.starts_with(['.', '-'])) {
        return Err(format!("{host:?} is not a valid host name"));
    }
    if scheme == "http" && !(host == "localhost" || ip.is_some_and(|i| i.is_loopback())) {
        return Err("Plain http:// is only allowed for a QCtrl on this system (localhost); use https://".into());
    }
    let host = if ip.is_some_and(|i| i.is_ipv6()) { format!("[{host}]") } else { host };
    Ok(match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}
const MAX_ACTIVITY: usize = 400;

struct Inner {
    fleet: FleetHandle,
    boards: Mutex<HashMap<String, BoardConfig>>,
    snapshots: Mutex<HashMap<String, BoardSnapshot>>,
    activity: Mutex<VecDeque<Activity>>,
    fingerprint: String,
    public_key: String,
    data_dir: PathBuf,
    resource_dir: Option<PathBuf>,
    api_key: Mutex<Option<String>>,
    qctrl_ca: Result<QctrlCa, String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QctrlCa {
    fingerprint: String,
    path: String,
}

fn load_qctrl_ca(data_dir: &PathBuf, resource_dir: &Option<PathBuf>) -> Result<QctrlCa, String> {
    let mut candidates = vec![data_dir.join("qctrl-ca.pem")];
    if let Some(r) = resource_dir {
        candidates.push(r.join("resources").join("qctrl").join("qctrl-ca.pem"));
    }
    for p in &candidates {
        if let Ok(b) = std::fs::read(p) {
            let fingerprint = qcore_core::pinning::set_qctrl_ca(b).map_err(|e| format!("{}: {e}", p.display()))?;
            return Ok(QctrlCa { fingerprint, path: p.display().to_string() });
        }
    }
    Err(format!("No QCtrl CA found (looked in {}). QCore cannot verify the control plane.", candidates.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")))
}
type Shared = Arc<Inner>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitialState {
    fingerprint: String,
    public_key: String,
    boards: Vec<BoardConfig>,
    snapshots: Vec<BoardSnapshot>,
    activity: Vec<Activity>,
    has_api_key: bool,
    qctrl_ca: Option<QctrlCa>,
    qctrl_ca_error: Option<String>,
    version: &'static str,
    api_base: String,
    data_dir: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupData {
    seed: Vec<u8>,
    devices: Vec<BoardConfig>,
}

fn config_path(dir: &PathBuf) -> PathBuf {
    dir.join("devices.json")
}
fn key_path(dir: &PathBuf) -> PathBuf {
    dir.join("api_key.txt")
}


async fn write_private(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, bytes).await.map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).await.map_err(|e| e.to_string())?;
    }
    tokio::fs::rename(&tmp, path).await.map_err(|e| e.to_string())
}

fn clean(mut b: BoardConfig) -> BoardConfig {
    b.api_base = api_base();
    b.api_key = None;
    b
}

async fn persist_boards(s: &Inner) -> Result<(), String> {
    let mut boards: Vec<BoardConfig> = s.boards.lock().await.values().cloned().map(clean).collect();
    boards.sort_by(|a, b| a.id.cmp(&b.id));
    let bytes = serde_json::to_vec_pretty(&boards).map_err(|e| e.to_string())?;
    write_private(&config_path(&s.data_dir), &bytes).await
}

fn for_ui(b: BoardConfig) -> BoardConfig {
    let mut b = clean(b);
    if !b.enroll_secret.is_empty() {
        b.enroll_secret = "installer".into();
    }
    b
}

fn with_key(mut b: BoardConfig, key: &Option<String>) -> BoardConfig {
    b.api_base = api_base();
    b.api_key = key.clone();
    b
}

#[tauri::command]
async fn initial_state(state: State<'_, Shared>) -> Result<InitialState, String> {
    let mut boards: Vec<BoardConfig> = state.boards.lock().await.values().cloned().map(for_ui).collect();
    boards.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(InitialState {
        fingerprint: state.fingerprint.clone(),
        public_key: state.public_key.clone(),
        boards,
        snapshots: state.snapshots.lock().await.values().cloned().collect(),
        activity: state.activity.lock().await.iter().cloned().collect(),
        has_api_key: state.api_key.lock().await.as_ref().is_some_and(|k| !k.trim().is_empty()),
        qctrl_ca: state.qctrl_ca.as_ref().ok().cloned(),
        qctrl_ca_error: state.qctrl_ca.as_ref().err().cloned(),
        version: env!("CARGO_PKG_VERSION"),
        api_base: api_base(),
        data_dir: state.data_dir.display().to_string(),
    })
}


#[tauri::command]
async fn get_snapshots(state: State<'_, Shared>) -> Result<Vec<BoardSnapshot>, String> {
    Ok(state.snapshots.lock().await.values().cloned().collect())
}

#[tauri::command]
async fn save_api_key(state: State<'_, Shared>, api_key: String) -> Result<(), String> {
    let key = api_key.trim().to_string();
    if key.is_empty() {
        return Err("The API key cannot be empty".into());
    }
    if key.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("The API key contains spaces or line breaks; paste it again without them".into());
    }
    write_private(&key_path(&state.data_dir), key.as_bytes()).await?;
    *state.api_key.lock().await = Some(key.clone());
    let configs: Vec<BoardConfig> = state.boards.lock().await.values().cloned().map(|b| with_key(b, &Some(key.clone()))).collect();
    for c in configs {
        state.fleet.upsert(c).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn save_api_base(state: State<'_, Shared>, api_base: String) -> Result<String, String> {
    let base = normalize_api_base(&api_base)?;
    write_private(&base_path(&state.data_dir), base.as_bytes()).await?;
    *API_BASE.write().unwrap_or_else(|e| e.into_inner()) = base.clone();
    let key = state.api_key.lock().await.clone();
    if key.is_some() {
        let configs: Vec<BoardConfig> = state.boards.lock().await.values().cloned().map(|b| with_key(b, &key)).collect();
        for c in configs {
            state.fleet.upsert(c).await.map_err(|e| e.to_string())?;
        }
    }
    persist_boards(&state).await?;
    Ok(base)
}

fn check_name(id: &str) -> Result<String, String> {
    let id = id.trim().to_string();
    if id.is_empty() {
        return Err("Give the device a name".into());
    }
    if id.chars().count() > 48 || id.chars().any(|c| c.is_control()) {
        return Err("The device name must be at most 48 characters".into());
    }
    Ok(id)
}

#[tauri::command]
async fn add_board(state: State<'_, Shared>, config: BoardConfig) -> Result<(), String> {
    let id = check_name(&config.id)?;
    let code = config.access_code.trim().to_lowercase();
    if !valid_pairing_key(&code) {
        return Err("The pairing key must be 32 hexadecimal characters (128 bits)".into());
    }
    let key = state.api_key.lock().await.clone().ok_or_else(|| "Enter your API key first".to_string())?;
    {
        let boards = state.boards.lock().await;
        if boards.contains_key(&id) {
            return Err(format!("There is already a device called {id}"));
        }
        if let Some(other) = boards.values().find(|b| b.access_code.trim().eq_ignore_ascii_case(&code)) {
            return Err(format!("{} already uses this pairing key; every device needs its own", other.id));
        }
    }
    let cfg = BoardConfig { id: id.clone(), access_code: code, daemon_pubkey: String::new(), api_base: api_base(), api_key: Some(key), poll_ms: 1000, server_configs: vec![], client_configs: vec![], config_sha256: None, enroll_secret: String::new() };
    state.fleet.upsert(cfg.clone()).await.map_err(|e| e.to_string())?;
    state.boards.lock().await.insert(id, cfg);
    persist_boards(&state).await
}

const ARCHES: [&str; 2] = ["x86_64", "aarch64"];

fn template_candidates(s: &Inner, arch: &str) -> Vec<PathBuf> {
    let name = format!("qnyx-linux-{arch}");
    let mut v = vec![s.data_dir.join("installers").join(&name)];
    if let Some(r) = &s.resource_dir {
        v.push(r.join("resources").join("qnyx").join(&name));
    }
    v
}

async fn load_template(s: &Inner, arch: &str) -> Option<(PathBuf, Vec<u8>)> {
    for p in template_candidates(s, arch) {
        if let Ok(b) = tokio::fs::read(&p).await {
            if installer::template_arch(&b).ok() == Some(arch) {
                return Some((p, b));
            }
        }
    }
    None
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateInfo {
    arch: &'static str,
    available: bool,
    looked_in: Vec<String>,
}

#[tauri::command]
async fn installer_templates(state: State<'_, Shared>) -> Result<Vec<TemplateInfo>, String> {
    let mut out = Vec::new();
    for arch in ARCHES {
        let available = load_template(&state, arch).await.is_some();
        out.push(TemplateInfo { arch, available, looked_in: template_candidates(&state, arch).iter().map(|p| p.display().to_string()).collect() });
    }
    Ok(out)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallerReport {
    path: String,
    file_name: String,
    arch: String,
    bytes: usize,
    controller_fingerprint: String,
}

async fn write_executable(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, bytes).await.map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).await.map_err(|e| e.to_string())?;
    }
    tokio::fs::rename(&tmp, path).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_installer(state: State<'_, Shared>, name: String, arch: String) -> Result<InstallerReport, String> {
    let id = check_name(&name)?;
    let arch = ARCHES.into_iter().find(|a| *a == arch).ok_or_else(|| format!("Unsupported architecture {arch}"))?;
    let key = state.api_key.lock().await.clone().ok_or_else(|| "Enter your API key first".to_string())?;
    if state.boards.lock().await.contains_key(&id) {
        return Err(format!("There is already a device called {id}"));
    }
    let (_, template) = load_template(&state, arch).await.ok_or_else(|| {
        format!("No QNyx {arch} binary is available to build the installer from. Put a QNyx release binary at {}.",
            template_candidates(&state, arch)[0].display())
    })?;
    state.qctrl_ca.as_ref().map_err(|e| e.clone())?;
    let installer_base = api_base();
    if !installer_base.starts_with("https://") {
        return Err(format!("Installers need an https:// QCtrl address (currently {installer_base}). Change it in Settings."));
    }
    let ca_pem = qcore_core::pinning::qctrl_ca_pem().ok_or("QCtrl CA not loaded")?;
    let identity = ControllerIdentity::load_or_create(&state.data_dir).await.map_err(|e| e.to_string())?;
    let secrets = installer::new_secrets();
    let created = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let bytes = installer::build(&template, &installer::Spec {
        device: &id,
        api_base: &installer_base,
        api_key: &key,
        access_code: &secrets.access_code,
        controller_pubkey_b64: &identity.public_b64(),
        enroll_secret_hex: &secrets.enroll_secret,
        qctrl_ca_pem: &ca_pem,
        created_unix: created,
    }).map_err(|e| e.to_string())?;

    let safe: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect();
    let file_name = format!("qnyx-install-{safe}-{arch}");
    let dir = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from("."));
    let mut path = dir.join(&file_name);
    let mut n = 1;
    while tokio::fs::try_exists(&path).await.unwrap_or(false) {
        path = dir.join(format!("{file_name}-{n}"));
        n += 1;
    }
    write_executable(&path, &bytes).await?;

    let cfg = BoardConfig { id: id.clone(), access_code: secrets.access_code.clone(), daemon_pubkey: String::new(), api_base: api_base(), api_key: Some(key), poll_ms: 1000, server_configs: vec![], client_configs: vec![], config_sha256: None, enroll_secret: secrets.enroll_secret.to_string() };
    let added = async {
        state.fleet.upsert(cfg.clone()).await.map_err(|e| e.to_string())?;
        state.boards.lock().await.insert(id.clone(), cfg);
        persist_boards(&state).await
    }.await;
    if let Err(e) = added {
        let _ = tokio::fs::remove_file(&path).await;
        let _ = state.fleet.remove(id.clone()).await;
        state.boards.lock().await.remove(&id);
        return Err(e);
    }
    Ok(InstallerReport {
        file_name: path.file_name().and_then(|s| s.to_str()).unwrap_or(&file_name).to_string(),
        path: path.display().to_string(),
        arch: arch.to_string(),
        bytes: bytes.len(),
        controller_fingerprint: identity.fingerprint(),
    })
}

#[tauri::command]
async fn rename_board(state: State<'_, Shared>, id: String, new_id: String) -> Result<(), String> {
    let new_id = check_name(&new_id)?;
    if new_id == id {
        return Ok(());
    }
    let key = state.api_key.lock().await.clone();
    let mut cfg = {
        let mut boards = state.boards.lock().await;
        if boards.contains_key(&new_id) {
            return Err(format!("There is already a device called {new_id}"));
        }
        let mut cfg = boards.remove(&id).ok_or_else(|| format!("Unknown device {id}"))?;
        cfg.id = new_id.clone();
        boards.insert(new_id.clone(), cfg.clone());
        cfg
    };
    cfg = with_key(cfg, &key);
    state.fleet.remove(id.clone()).await.map_err(|e| e.to_string())?;
    state.snapshots.lock().await.remove(&id);
    state.fleet.upsert(cfg).await.map_err(|e| e.to_string())?;
    persist_boards(&state).await
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum RoomOutcome {
    Destroyed,
    AlreadyGone,
    Kept,
}

#[derive(Serialize)]
struct RemoveReport {
    room: RoomOutcome,
}

#[tauri::command]
async fn remove_board(state: State<'_, Shared>, id: String, force: Option<bool>) -> Result<RemoveReport, String> {
    let force = force.unwrap_or(false);
    let cfg = state.boards.lock().await.get(&id).cloned().ok_or_else(|| format!("Unknown device {id}"))?;
    let key = state.api_key.lock().await.clone();
    let room_id = state.snapshots.lock().await.get(&id).and_then(|s| s.room_id.clone());

    state.fleet.suspend(id.clone()).await.map_err(|e| e.to_string())?;

    let outcome = match &key {
        None => Err("Enter your API key first: QCore needs it to ask the control plane to delete the room.".to_string()),
        Some(_) => match ControllerIdentity::load_or_create(&state.data_dir).await {
            Err(e) => Err(e.to_string()),
            Ok(identity) => destroy_room(&with_key(cfg.clone(), &key), &identity, room_id.as_deref()).await,
        },
    };
    let room = match outcome {
        Ok(RoomRemoval::Destroyed) => RoomOutcome::Destroyed,
        Ok(RoomRemoval::AlreadyGone) => RoomOutcome::AlreadyGone,
        Err(_) if force => RoomOutcome::Kept,
        Err(e) => {
            if key.is_some() {
                let _ = state.fleet.upsert(with_key(cfg, &key)).await;
            }
            return Err(e);
        }
    };

    state.fleet.remove(id.clone()).await.map_err(|e| e.to_string())?;
    state.boards.lock().await.remove(&id);
    state.snapshots.lock().await.remove(&id);
    persist_boards(&state).await?;
    Ok(RemoveReport { room })
}


#[tauri::command]
async fn send_command(state: State<'_, Shared>, id: String, command: Command) -> Result<AckInfo, String> {
    state.fleet.command(id, command).await
}


#[tauri::command]
async fn configure_board(state: State<'_, Shared>, id: String, server: Vec<Value>, client: Vec<Value>) -> Result<AckInfo, String> {
    if server.len() > 64 || client.len() > 64 {
        return Err("A device can have at most 64 servers and 64 clients".into());
    }
    let ack = state.fleet.configure(id.clone(), server.clone(), client.clone()).await?;
    if ack.applied {
        if let Some(b) = state.boards.lock().await.get_mut(&id) {
            b.server_configs = server;
            b.client_configs = client;
            b.config_sha256 = ack.desired_sha256.clone();
        }
        persist_boards(&state).await?;
    }
    Ok(ack)
}

#[tauri::command]
async fn export_backup(state: State<'_, Shared>) -> Result<BackupData, String> {
    let identity = ControllerIdentity::load_or_create(&state.data_dir).await.map_err(|e| e.to_string())?;
    let seed = identity.seed_bytes().map_err(|e| e.to_string())?;
    let mut devices: Vec<BoardConfig> = state.boards.lock().await.values().cloned().map(clean).collect();
    devices.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(BackupData { seed, devices })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotationReport {
    fingerprint: String,
    rotated: Vec<String>,
    failed: Vec<String>,
    room_errors: Vec<String>,
    retired: String,
}

#[tauri::command]
async fn rotate_controller(state: State<'_, Shared>) -> Result<RotationReport, String> {
    let key = state.api_key.lock().await.clone().ok_or("Enter your API key first: the new controller has to sign in to the control plane.")?;
    let old = ControllerIdentity::load_or_create(&state.data_dir).await.map_err(|e| e.to_string())?;
    old.seed_bytes().map_err(|e| e.to_string())?;
    let new = ControllerIdentity::generate(&state.data_dir).map_err(|e| e.to_string())?;
    let staged = new.stage().await.map_err(|e| e.to_string())?;
    let snaps: Vec<BoardSnapshot> = state.snapshots.lock().await.values().cloned().collect();
    let boards = state.boards.lock().await.clone();
    let (mut rotated, mut failed, mut room_errors) = (Vec::new(), Vec::new(), Vec::new());
    let mut ids: Vec<&String> = boards.keys().collect();
    ids.sort();
    for id in ids {
        let snap = snaps.iter().find(|s| &s.id == id);
        let target = match snap {
            Some(s) if s.state == "ready" && s.pin == "mine" && !s.daemon_pubkey.is_empty() => s,
            Some(s) => {
                failed.push(format!("{id}: not connected and pinned to this controller ({}, {})", s.state, s.pin));
                continue;
            }
            None => {
                failed.push(format!("{id}: not connected"));
                continue;
            }
        };
        let sig = match new.sign_rotation(&target.daemon_pubkey, &old.public) {
            Ok(s) => s,
            Err(e) => {
                failed.push(format!("{id}: {e}"));
                continue;
            }
        };
        match state.fleet.command(id.clone(), Command::RotateController { pubkey: new.public_b64(), sig }).await {
            Ok(ack) if ack.ok && ack.applied => {
                rotated.push(id.clone());
                let _ = state.fleet.suspend(id.clone()).await;
                if let Err(e) = destroy_room(&with_key(boards[id].clone(), &Some(key.clone())), &old, target.room_id.as_deref()).await {
                    room_errors.push(format!("{id}: {e}"));
                }
            }
            Ok(ack) => failed.push(format!("{id}: {}", ack.summary())),
            Err(e) => failed.push(format!("{id}: {e}")),
        }
    }
    if rotated.is_empty() {
        let _ = tokio::fs::remove_file(&staged).await;
        return Err(format!("No device accepted the new controller, so nothing was changed. {}", failed.join("; ")));
    }
    let retired = old.retire().await.map_err(|e| e.to_string())?;
    let seed = new.seed_bytes().map_err(|e| e.to_string())?;
    ControllerIdentity::restore_seed(&state.data_dir, &seed).await.map_err(|e| e.to_string())?;
    let _ = tokio::fs::remove_file(&staged).await;
    Ok(RotationReport { fingerprint: new.fingerprint(), rotated, failed, room_errors, retired: retired.display().to_string() })
}

#[tauri::command]
async fn restore_identity_seed(state: State<'_, Shared>, seed: Vec<u8>) -> Result<(), String> {
    ControllerIdentity::restore_seed(&state.data_dir, &seed).await.map_err(|e| e.to_string())
}



#[tauri::command]
async fn restore_devices(state: State<'_, Shared>, devices: Vec<BoardConfig>) -> Result<(), String> {
    let mut map = HashMap::new();
    for mut c in devices {
        c.id = c.id.trim().to_string();
        c.access_code = c.access_code.trim().to_lowercase();
        if c.id.is_empty() || !valid_pairing_key(&c.access_code) {
            continue;
        }
        c.api_base = api_base();
        c.daemon_pubkey = c.daemon_pubkey.trim().to_string();
        c.enroll_secret = c.enroll_secret.trim().to_ascii_lowercase();
        if !valid_enroll_secret(&c.enroll_secret) {
            c.enroll_secret.clear();
        }
        c.api_key = None;
        c.poll_ms = 1000;
        c.config_sha256 = None;
        map.insert(c.id.clone(), c);
    }
    *state.boards.lock().await = map;
    persist_boards(&state).await
}


#[tauri::command]
async fn save_download(name: String, bytes: Vec<u8>) -> Result<String, String> {
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect();
    let dir = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from("."));
    let mut path = dir.join(&safe);
    let mut n = 1;
    while tokio::fs::try_exists(&path).await.unwrap_or(false) {
        let (stem, ext) = safe.rsplit_once('.').unwrap_or((&safe, ""));
        path = dir.join(format!("{stem}-{n}{}{ext}", if ext.is_empty() { "" } else { "." }));
        n += 1;
    }
    write_private(&path, &bytes).await?;
    Ok(path.display().to_string())
}

#[tauri::command]
async fn reveal_in_finder(path: String) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg("-R").arg(&path).spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
    Ok(())
}

#[tauri::command]
fn restart_app(app: AppHandle) {
    app.restart();
}


async fn pump(app: AppHandle, s: Shared, mut rx: tokio::sync::mpsc::Receiver<FleetEvent>) {
    while let Some(ev) = rx.recv().await {
        match ev {
            FleetEvent::Snapshot(snap) => {
                s.snapshots.lock().await.insert(snap.id.clone(), snap.clone());
                let _ = app.emit("fleet://snapshot", snap);
            }
            FleetEvent::Removed(id) => {
                s.snapshots.lock().await.remove(&id);
                let _ = app.emit("fleet://removed", id);
            }
            FleetEvent::Config { board, server, client, sha256 } => {
                let known = {
                    let mut boards = s.boards.lock().await;
                    match boards.get_mut(&board) {
                        Some(b) => {
                            let changed = b.server_configs != server || b.client_configs != client;
                            b.server_configs = server.clone();
                            b.client_configs = client.clone();
                            b.config_sha256 = Some(sha256.clone());
                            Some(changed)
                        }
                        None => None,
                    }
                };
                if let Some(changed) = known {
                    let _ = persist_boards(&s).await;
                    let _ = app.emit("fleet://config", serde_json::json!({ "board": board, "server": server, "client": client, "sha256": sha256, "changed": changed }));
                }
            }
            FleetEvent::DaemonPinned { board, pubkey } => {
                let pinned = {
                    let mut boards = s.boards.lock().await;
                    match boards.get_mut(&board) {
                        Some(b) if b.daemon_pubkey.trim().is_empty() => {
                            b.daemon_pubkey = pubkey;
                            true
                        }
                        _ => false,
                    }
                };
                if pinned {
                    let _ = persist_boards(&s).await;
                }
            }
            FleetEvent::Activity(a) => {
                {
                    let mut log = s.activity.lock().await;
                    if log.len() >= MAX_ACTIVITY {
                        log.pop_front();
                    }
                    log.push_back(a.clone());
                }
                let _ = app.emit("fleet://activity", a);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_api_base as n;

    #[test]
    fn qctrl_addresses_are_normalized_and_checked() {
        assert_eq!(n("xaocindustries.com:8080").unwrap(), "https://xaocindustries.com:8080");
        assert_eq!(n(" https://QCtrl.Example.com:8443/ ").unwrap(), "https://qctrl.example.com:8443");
        assert_eq!(n("qctrl.example.com").unwrap(), "https://qctrl.example.com");
        assert_eq!(n("203.0.113.7:8080").unwrap(), "https://203.0.113.7:8080");
        assert_eq!(n("[2001:db8::1]:8080").unwrap(), "https://[2001:db8::1]:8080");
        assert_eq!(n("http://127.0.0.1:9001").unwrap(), "http://127.0.0.1:9001");
        assert_eq!(n("http://localhost:9001").unwrap(), "http://localhost:9001");
        for bad in ["", "http://xaocindustries.com:8080", "ftp://x.com", "x.com/api", "x.com:0", "x.com:99999", "user@x.com", "-x.com", "x com"] {
            assert!(n(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("QNyx");
            let resource_dir = app.path().resource_dir().ok();
            if let Ok(saved) = std::fs::read_to_string(base_path(&data_dir)) {
                match normalize_api_base(&saved) {
                    Ok(b) => *API_BASE.write().unwrap_or_else(|e| e.into_inner()) = b,
                    Err(e) => eprintln!("QCore: ignoring saved QCtrl address: {e}"),
                }
            }
            let qctrl_ca = load_qctrl_ca(&data_dir, &resource_dir);
            if let Err(e) = &qctrl_ca {
                eprintln!("QCore: {e}");
            }
            let (shared, rx) = tauri::async_runtime::block_on(async move {
                tokio::fs::create_dir_all(&data_dir).await?;
                let identity = ControllerIdentity::load_or_create(&data_dir).await?;
                let (fingerprint, public_key) = (identity.fingerprint(), identity.public_b64());
                let key_file = key_path(&data_dir);
                let api_key = if tokio::fs::try_exists(&key_file).await.unwrap_or(false) {
                    tokio::fs::read_to_string(&key_file).await.ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
                } else {
                    None
                };
                let boards_file = config_path(&data_dir);
                let boards: HashMap<String, BoardConfig> = if tokio::fs::try_exists(&boards_file).await.unwrap_or(false) {
                    serde_json::from_slice::<Vec<BoardConfig>>(&tokio::fs::read(&boards_file).await.unwrap_or_default())
                        .unwrap_or_default()
                        .into_iter()
                        .map(|b| with_key(b, &api_key))
                        .map(|b| (b.id.clone(), b))
                        .collect()
                } else {
                    HashMap::new()
                };
                let (fleet, rx) = Fleet::start(identity);
                if api_key.is_some() {
                    for c in boards.values() {
                        let _ = fleet.upsert(c.clone()).await;
                    }
                }
                let shared: Shared = Arc::new(Inner {
                    fleet,
                    boards: Mutex::new(boards),
                    snapshots: Mutex::new(HashMap::new()),
                    activity: Mutex::new(VecDeque::new()),
                    fingerprint,
                    public_key,
                    data_dir,
                    resource_dir,
                    api_key: Mutex::new(api_key),
                    qctrl_ca,
                });
                Ok::<_, anyhow::Error>((shared, rx))
            })
            .map_err(Box::<dyn std::error::Error>::from)?;
            app.manage(shared.clone());
            tauri::async_runtime::spawn(pump(app.handle().clone(), shared, rx));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            initial_state,
            get_snapshots,
            save_api_key,
            save_api_base,
            add_board,
            installer_templates,
            create_installer,
            rename_board,
            remove_board,
            send_command,
            configure_board,
            export_backup,
            restore_identity_seed,
            rotate_controller,
            restore_devices,
            save_download,
            reveal_in_finder,
            restart_app
        ])
        .run(tauri::generate_context!())
        .expect("error while running QCore");
}
