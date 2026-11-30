use crate::{
    boardv2,
    crypto::ControllerIdentity,
    protocol::{AckInfo, Command, Document},
    seq::{Pin, PinReport, SeqTracker},
};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin as StdPin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};

const ACK_TIMEOUT: Duration = Duration::from_secs(25);
const CALLER_TIMEOUT: Duration = Duration::from_secs(45);
const RESYNC_GAP: Duration = Duration::from_secs(10);
const SILENCE_REHANDSHAKE: Duration = Duration::from_secs(90);
const JOIN_DEADLINE: Duration = Duration::from_secs(600);
const MAX_EVENTS: usize = 100;
const MAX_LOG_LINES: usize = 1000;
const WAITING_LONG: &str = "Still waiting for the daemon to join with this pairing key (checking every 15 s)";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BoardConfig {
    pub id: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    pub access_code: String,
    #[serde(default)]
    pub daemon_pubkey: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_poll")]
    pub poll_ms: u64,
    #[serde(default)]
    pub server_configs: Vec<Value>,
    #[serde(default)]
    pub client_configs: Vec<Value>,
    
    #[serde(default)]
    pub config_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enroll_secret: String,
}
fn default_api_base() -> String {
    "https://xaocindustries.com:8080".to_string()
}
fn default_poll() -> u64 {
    1000
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct BoardSnapshot {
    pub id: String,
    
    pub state: String,
    
    pub detail: String,
    
    pub daemon: Value,
    
    pub status: Value,
    pub log: Vec<String>,
    pub events: Vec<Value>,
    pub last_error: Option<String>,
    
    pub last_update_ms: u128,
    
    pub sequence: u64,
    
    pub next_seq: Option<u64>,
    
    pub pin: String,
    pub pinned_fingerprint: Option<String>,
    pub daemon_pubkey: String,
    pub daemon_fingerprint: String,
    #[serde(default)]
    pub room_id: Option<String>,
    
    pub config_sha256: Option<String>,
    
    pub in_sync: Option<bool>,
    
    pub busy: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Activity {
    pub board: String,
    pub at_ms: u128,
    pub level: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub enum FleetEvent {
    Snapshot(BoardSnapshot),
    Removed(String),
    
    Config { board: String, server: Vec<Value>, client: Vec<Value>, sha256: String },
    DaemonPinned { board: String, pubkey: String },
    Activity(Activity),
}

#[derive(Clone, Debug)]
pub enum OutKind {
    Command(Command),
    Configure { server: Vec<Value>, client: Vec<Value> },
}

struct Outbound {
    kind: OutKind,
    reply: Option<oneshot::Sender<Result<AckInfo, String>>>,
    tries: u8,
}

enum FleetCommand {
    Upsert(BoardConfig),
    Remove(String),
    Suspend(String, oneshot::Sender<()>),
    Send { id: String, kind: OutKind, reply: oneshot::Sender<Result<AckInfo, String>> },
}

#[derive(Clone)]
pub struct FleetHandle {
    tx: mpsc::Sender<FleetCommand>,
}

pub struct Fleet;

impl Fleet {
    pub fn start(identity: ControllerIdentity) -> (FleetHandle, mpsc::Receiver<FleetEvent>) {
        let (tx, mut rx) = mpsc::channel::<FleetCommand>(256);
        let (etx, erx) = mpsc::channel::<FleetEvent>(4096);
        let identity = Arc::new(identity);
        tokio::spawn(async move {
            let mut workers: HashMap<String, (JoinHandle<()>, mpsc::Sender<Outbound>)> = HashMap::new();
            while let Some(c) = rx.recv().await {
                match c {
                    FleetCommand::Upsert(cfg) => {
                        if let Some((h, _)) = workers.remove(&cfg.id) {
                            h.abort();
                        }
                        let (otx, orx) = mpsc::channel(16);
                        let (id, iden, ev) = (cfg.id.clone(), identity.clone(), etx.clone());
                        let h = tokio::spawn(run_board(cfg, iden, ev, orx));
                        workers.insert(id, (h, otx));
                    }
                    FleetCommand::Remove(id) => {
                        if let Some((h, _)) = workers.remove(&id) {
                            h.abort();
                        }
                        let _ = etx.send(FleetEvent::Removed(id)).await;
                    }
                    FleetCommand::Suspend(id, done) => {
                        if let Some((h, _)) = workers.remove(&id) {
                            h.abort();
                            let _ = h.await;
                        }
                        let _ = done.send(());
                    }
                    FleetCommand::Send { id, kind, reply } => match workers.get(&id) {
                        None => {
                            let _ = reply.send(Err(format!("Unknown device {id}")));
                        }
                        Some((_, otx)) => {
                            if let Err(e) = otx.try_send(Outbound { kind, reply: Some(reply), tries: 0 }) {
                                let o = match e {
                                    mpsc::error::TrySendError::Full(o) | mpsc::error::TrySendError::Closed(o) => o,
                                };
                                if let Some(r) = o.reply {
                                    let _ = r.send(Err(format!("{id} is busy; try again in a moment")));
                                }
                            }
                        }
                    },
                }
            }
            for (_, (h, _)) in workers.drain() {
                h.abort();
            }
        });
        (FleetHandle { tx }, erx)
    }
}

impl FleetHandle {
    pub async fn upsert(&self, c: BoardConfig) -> Result<()> {
        self.tx.send(FleetCommand::Upsert(c)).await.map_err(|_| anyhow!("fleet stopped"))
    }
    pub async fn remove(&self, id: String) -> Result<()> {
        self.tx.send(FleetCommand::Remove(id)).await.map_err(|_| anyhow!("fleet stopped"))
    }
    pub async fn suspend(&self, id: String) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(FleetCommand::Suspend(id, tx)).await.map_err(|_| anyhow!("fleet stopped"))?;
        rx.await.map_err(|_| anyhow!("fleet stopped"))
    }
    async fn send(&self, id: String, kind: OutKind) -> Result<AckInfo, String> {
        let (reply, rx) = oneshot::channel();
        self.tx.send(FleetCommand::Send { id, kind, reply }).await.map_err(|_| "fleet stopped".to_string())?;
        match timeout(CALLER_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("The device was removed or its connection was reset before it answered".into()),
            Err(_) => Err("Timed out waiting for the daemon".into()),
        }
    }
    
    pub async fn command(&self, id: String, c: Command) -> Result<AckInfo, String> {
        self.send(id, OutKind::Command(c)).await
    }
    
    pub async fn configure(&self, id: String, server: Vec<Value>, client: Vec<Value>) -> Result<AckInfo, String> {
        self.send(id, OutKind::Configure { server, client }).await
    }
}





#[derive(Deserialize)]
struct Msg {
    id: i64,
    sender_user_id: String,
    body: String,
}

fn now_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

fn field(v: &Value, k: &str) -> Result<String> {
    v[k].as_str().map(str::to_owned).ok_or_else(|| anyhow!("the control plane's response is missing \"{k}\""))
}

fn http_status(e: &anyhow::Error) -> Option<StatusCode> {
    e.chain().find_map(|c| c.downcast_ref::<reqwest::Error>()).and_then(|e| e.status())
}

fn is_unauthorized(e: &anyhow::Error) -> bool {
    matches!(http_status(e), Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN))
}


fn tls_failure(e: &anyhow::Error) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e.as_ref());
    while let Some(err) = cur {
        let mut inner: Option<&rustls::Error> = None;
        let mut io = err.downcast_ref::<std::io::Error>();
        while let Some(payload) = io.and_then(|i| i.get_ref()) {
            if let Some(r) = payload.downcast_ref::<rustls::Error>() {
                inner = Some(r);
                break;
            }
            io = payload.downcast_ref::<std::io::Error>();
        }
        if let Some(t) = err.downcast_ref::<rustls::Error>().or(inner) {
            return Some(match t {
                rustls::Error::InvalidCertificate(c) => format!(
                    "The control plane presented a certificate that the pinned QCtrl CA did not issue ({c:?}). QCore refused to connect: this could be interception, or the CA bundled with QCore is wrong."
                ),
                rustls::Error::PeerIncompatible(_) | rustls::Error::AlertReceived(_) => format!(
                    "The control plane does not support post-quantum TLS (ML-KEM-1024 with ML-DSA-87): {t}. QCore refused to connect."
                ),
                other => format!("Secure connection to the control plane failed: {other}"),
            });
        }
        cur = err.source();
    }
    None
}

pub fn human_error(e: &anyhow::Error) -> String {
    if let Some(s) = http_status(e) {
        return match s {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => format!(
                "The control plane rejected the request (HTTP {}). Check the API key and the pairing key in Settings.",
                s.as_u16()
            ),
            StatusCode::NOT_FOUND => "The control plane does not know this board (HTTP 404).".into(),
            StatusCode::CONFLICT => "The control plane reports a conflict (HTTP 409): this identity or pairing key is already in use.".into(),
            _ => format!("The control plane answered with HTTP {}.", s.as_u16()),
        };
    }
    if let Some(t) = tls_failure(e) {
        return t;
    }
    if let Some(r) = e.chain().find_map(|c| c.downcast_ref::<reqwest::Error>()) {
        if r.is_timeout() {
            return "The control plane did not answer in time. Check the network connection.".into();
        }
        if r.is_connect() {
            return "Cannot reach the control plane. Check the network connection.".into();
        }
    }
    format!("{e:#}")
}

fn log_lines(v: &Value) -> Vec<String> {
    let all: Vec<String> = match v {
        Value::String(s) => s.lines().map(str::to_owned).collect(),
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect(),
        _ => vec![],
    };
    let skip = all.len().saturating_sub(MAX_LOG_LINES);
    all.into_iter().skip(skip).collect()
}

async fn json_of(r: reqwest::RequestBuilder) -> Result<Value> {
    Ok(r.send().await?.error_for_status()?.json().await?)
}

async fn get_msgs(http: &Client, url: &str, token: &str, after: i64) -> Result<Vec<Msg>> {
    Ok(http.get(format!("{url}?after={after}&wait=8&limit=100")).bearer_auth(token).send().await?.error_for_status()?.json().await?)
}

async fn latest(http: &Client, url: &str, token: &str) -> Result<i64> {
    let r = http.get(format!("{url}?after=latest")).bearer_auth(token).send().await?;
    if r.status().is_success() {
        if let Some(v) = r.headers().get("x-last-id").and_then(|x| x.to_str().ok()).and_then(|x| x.parse().ok()) {
            return Ok(v);
        }
    }
    Ok(0)
}

async fn put(http: &Client, url: &str, token: &str, body: &str) -> Result<Value> {
    Ok(http.put(url).bearer_auth(token).json(&json!({ "body": body })).send().await?.error_for_status()?.json().await?)
}

async fn auth_attempt(http: &Client, base: &str, id: &ControllerIdentity, purpose: &str, code: Option<&str>) -> Result<reqwest::Response> {
    let challenge: Value = json_of(http.post(format!("{base}/v1/challenge")).json(&json!({ "pubkey": id.public_b64(), "purpose": purpose }))).await?;
    let cid = field(&challenge, "challenge_id")?;
    let nonce = field(&challenge, "nonce")?;
    let signature = B64.encode(id.sign_auth(purpose, &cid, &nonce)?);
    let mut body = json!({ "pubkey": id.public_b64(), "challenge_id": cid, "signature": signature });
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    Ok(http.put(format!("{base}/v1/{purpose}")).json(&body).send().await?)
}

async fn sign_in(http: &Client, base: &str, id: &ControllerIdentity, pairing_code: &str) -> Result<(String, String)> {
    let login = auth_attempt(http, base, id, "login", None).await?;
    let response = if login.status() == StatusCode::UNAUTHORIZED {
        
        let code = pairing_code.trim();
        if !valid_pairing_key(code) {
            return Err(anyhow!("The pairing key must be 32 hexadecimal characters (128 bits)."));
        }
        auth_attempt(http, base, id, "register", Some(code)).await?.error_for_status()?
    } else {
        login.error_for_status()?
    };
    let v: Value = response.json().await?;
    Ok((field(&v, "access_token")?, field(&v, "user_id")?))
}

async fn login_existing(http: &Client, base: &str, id: &ControllerIdentity) -> Result<Option<String>> {
    let r = auth_attempt(http, base, id, "login", None).await?;
    if r.status() == StatusCode::UNAUTHORIZED {
        return Ok(None);
    }
    let v: Value = r.error_for_status()?.json().await?;
    Ok(Some(field(&v, "access_token")?))
}

pub fn valid_enroll_secret(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_enroll_secret(s: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let s = s.trim();
    if !valid_enroll_secret(s) {
        return None;
    }
    hex::decode(s).ok().map(zeroize::Zeroizing::new)
}

pub fn valid_pairing_key(code: &str) -> bool {
    code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_room_id(r: &str) -> bool {
    r.len() == 36 && r.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; BLOCK], [0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

pub fn derive_room_id(pairing_key: &str) -> String {
    let mac = hmac_sha256(b"qctrl-deterministic-room-v1:", pairing_key.trim().as_bytes());
    let h = hex::encode(&mac[..16]);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomRemoval {
    Destroyed,
    AlreadyGone,
}

pub async fn destroy_room(cfg: &BoardConfig, id: &ControllerIdentity, known_room: Option<&str>) -> Result<RoomRemoval, String> {
    run_destroy(cfg, id, known_room).await.map_err(|e| human_error(&e))
}

async fn run_destroy(cfg: &BoardConfig, id: &ControllerIdentity, known_room: Option<&str>) -> Result<RoomRemoval> {
    let (http, base) = api_client(cfg)?;
    let room = match known_room.map(str::trim).filter(|r| is_room_id(r)) {
        Some(r) => r.to_ascii_lowercase(),
        None => derive_room_id(&cfg.access_code),
    };
    let Some(token) = login_existing(&http, &base, id).await? else {
        return Err(anyhow!("The control plane does not know this controller under the current API key (was the API key changed?), so it cannot delete the room."));
    };
    let r = http.delete(format!("{base}/v1/boards/{room}")).bearer_auth(&token).send().await?;
    if r.status() == StatusCode::NOT_FOUND {
        return Ok(RoomRemoval::AlreadyGone);
    }
    r.error_for_status()?;
    Ok(RoomRemoval::Destroyed)
}

type PollFut = StdPin<Box<dyn Future<Output = Result<Vec<Msg>>> + Send>>;

async fn poll_opt(f: &mut Option<PollFut>) -> Result<Vec<Msg>> {
    match f {
        Some(f) => f.await,
        None => std::future::pending().await,
    }
}






struct Persist {
    snap: BoardSnapshot,
    known_sha: Option<String>,
    pinned_daemon: String,
    enroll_secret: Option<zeroize::Zeroizing<Vec<u8>>>,
}

async fn emit(events: &mpsc::Sender<FleetEvent>, snap: &BoardSnapshot) {
    let _ = events.try_send(FleetEvent::Snapshot(snap.clone()));
}

fn reject(o: Outbound, msg: impl Into<String>) {
    if let Some(r) = o.reply {
        let _ = r.send(Err(msg.into()));
    }
}

async fn run_board(cfg: BoardConfig, id: Arc<ControllerIdentity>, events: mpsc::Sender<FleetEvent>, mut cmds: mpsc::Receiver<Outbound>) {
    let mut p = Persist {
        snap: BoardSnapshot { id: cfg.id.clone(), state: "connecting".into(), pin: "unknown".into(), daemon: json!({}), status: json!({}), ..Default::default() },
        known_sha: cfg.config_sha256.clone(),
        pinned_daemon: cfg.daemon_pubkey.trim().to_string(),
        enroll_secret: parse_enroll_secret(&cfg.enroll_secret),
    };
    p.snap.config_sha256 = p.known_sha.clone();
    let mut backoff = 2u64;
    loop {
        let started = Instant::now();
        let r = connect_and_run(&cfg, &id, &events, &mut cmds, &mut p).await;
        let e = match r {
            Ok(()) => continue,
            Err(e) => e,
        };
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 2;
        }
        let msg = human_error(&e);
        p.snap.state = "backoff".into();
        p.snap.detail = format!("Reconnecting in {backoff}s");
        p.snap.last_error = Some(msg.clone());
        p.snap.busy = false;
        emit(&events, &p.snap).await;
        let _ = events.try_send(FleetEvent::Activity(Activity { board: cfg.id.clone(), at_ms: now_ms(), level: "error".into(), message: format!("Connection lost: {msg}") }));
        let until = Instant::now() + Duration::from_secs(backoff);
        while Instant::now() < until {
            tokio::select! {
                _ = sleep(until.saturating_duration_since(Instant::now())) => {}
                Some(o) = cmds.recv() => reject(o, format!("{} is offline right now: {msg}", cfg.id)),
            }
        }
        backoff = (backoff * 2).min(60);
    }
}

struct InFlight {
    seq: u64,
    out: Outbound,
    sent_at: Instant,
}

struct Conn<'a> {
    cfg: &'a BoardConfig,
    id: &'a ControllerIdentity,
    my_fp: String,
    http: Client,
    token: String,
    msgs_url: String,
    auth_url: String,
    peer_id: String,
    daemon_pk: Vec<u8>,
    board_id: String,
    initiator: bool,
    keys: Option<boardv2::Keys>,
    pending: Option<boardv2::Pending>,
    last_init: Option<Vec<u8>>,
    msg_cur: i64,
    auth_cur: i64,
    hs_at: Instant,
    last_heard: Instant,
    last_rehs: Instant,
    p: &'a mut Persist,
    events: mpsc::Sender<FleetEvent>,
    pin: Pin,
    seq: SeqTracker,
    inflight: Option<InFlight>,
    internal: VecDeque<Outbound>,
    pin_queued: bool,
    fetch_queued: bool,
    fails: u32,
    reset_msgs: bool,
    reset_auth: bool,
    reported_ready: bool,
    awaiting_proof: bool,
}

async fn wait_rejecting(cmds: &mut mpsc::Receiver<Outbound>, d: Duration, why: &str) {
    let until = Instant::now() + d;
    while Instant::now() < until {
        tokio::select! {
            _ = sleep(until.saturating_duration_since(Instant::now())) => {}
            Some(o) = cmds.recv() => reject(o, why.to_string()),
        }
    }
}

fn api_client(cfg: &BoardConfig) -> Result<(Client, String)> {
    let base = cfg.api_base.trim_end_matches('/').to_string();
    let lower = base.to_ascii_lowercase();
    let loopback_http = lower.starts_with("http://127.0.0.1") || lower.starts_with("http://localhost") || lower.starts_with("http://[::1]");
    if !lower.starts_with("https://") && !loopback_http { return Err(anyhow!("QCtrl API must use HTTPS unless it is bound to loopback")); }
    if loopback_http {
        let authority = lower.strip_prefix("http://").unwrap_or_default().split('/').next().unwrap_or_default();
        if !(authority == "localhost" || authority.starts_with("localhost:") || authority == "127.0.0.1" || authority.starts_with("127.0.0.1:") || authority == "[::1]" || authority.starts_with("[::1]:")) { return Err(anyhow!("non-loopback HTTP API endpoint is not permitted")); }
    }
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(k) = &cfg.api_key {
        headers.insert("X-API-Key", reqwest::header::HeaderValue::from_str(k.trim())?);
    }
    crate::pinning::ensure_default_provider();
    let mut b = Client::builder().timeout(Duration::from_secs(15)).pool_max_idle_per_host(8).default_headers(headers);
    if base.starts_with("https://") {
        b = b.use_preconfigured_tls(crate::pinning::client_tls()?);
    }
    let http = b.build()?;
    Ok((http, base))
}

async fn connect_and_run(cfg: &BoardConfig, id: &ControllerIdentity, events: &mpsc::Sender<FleetEvent>, cmds: &mut mpsc::Receiver<Outbound>, p: &mut Persist) -> Result<()> {
    let (http, base) = api_client(cfg)?;

    p.snap.state = "connecting".into();
    p.snap.detail = "Signing in to the control plane".into();
    p.snap.last_error = None;
    emit(events, &p.snap).await;
    let (token, user) = sign_in(&http, &base, id, &cfg.access_code).await?;

    p.snap.state = "waiting_daemon".into();
    p.snap.detail = "Waiting for the daemon to join with this pairing key".into();
    emit(events, &p.snap).await;
    let deadline = Instant::now() + JOIN_DEADLINE;
    let join = loop {
        let v = json_of(http.put(format!("{base}/v1/join")).bearer_auth(&token).json(&json!({ "code": cfg.access_code }))).await?;
        if let Some(room) = v["board_id"].as_str().filter(|r| is_room_id(r)) {
            if p.snap.room_id.as_deref() != Some(room) {
                p.snap.room_id = Some(room.to_string());
                emit(events, &p.snap).await;
            }
        }
        if v["peers"].get(0).is_some() {
            break v;
        }
        let every = if Instant::now() >= deadline {
            if p.snap.detail != WAITING_LONG {
                p.snap.detail = WAITING_LONG.into();
                emit(events, &p.snap).await;
            }
            Duration::from_secs(15)
        } else {
            Duration::from_secs(3)
        };
        wait_rejecting(cmds, every, &format!("{} has not connected yet (waiting for its daemon)", cfg.id)).await;
    };
    let peer = &join["peers"][0];
    let peer_id = field(peer, "user_id")?;
    let peer_pk = field(peer, "identity_public_key")?;
    let daemon_pk = B64.decode(peer_pk.trim())?;
    if !p.pinned_daemon.is_empty() && peer_pk.trim() != p.pinned_daemon {
        return Err(anyhow!(
            "The board peer for this pairing key is not the daemon pinned for this device (expected {}, got {}). Refusing to talk to it.",
            &hex::encode(Sha256::digest(B64.decode(&p.pinned_daemon).unwrap_or_default()))[..16],
            &hex::encode(Sha256::digest(&daemon_pk))[..16]
        ));
    }
    let board_id = field(&join, "board_id")?;
    p.snap.daemon_pubkey = peer_pk.trim().to_string();
    p.snap.daemon_fingerprint = hex::encode(Sha256::digest(&daemon_pk));
    p.snap.state = "handshaking".into();
    p.snap.detail = "Securing the channel (ML-KEM-1024)".into();
    emit(events, &p.snap).await;

    let msgs_url = format!("{base}/v1/boards/{board_id}/messages");
    let auth_url = format!("{base}/v1/boards/{board_id}/auth");
    let initiator = user < peer_id;
    let now = Instant::now();
    let mut c = Conn {
        cfg,
        id,
        my_fp: id.fingerprint(),
        msg_cur: latest(&http, &msgs_url, &token).await?,
        http,
        token,
        msgs_url,
        auth_url,
        peer_id,
        daemon_pk,
        board_id: board_id.clone(),
        initiator,
        keys: None,
        pending: None,
        last_init: None,
        auth_cur: 0, 
        hs_at: now,
        last_heard: now,
        last_rehs: now,
        p,
        events: events.clone(),
        pin: Pin::Unknown,
        seq: SeqTracker::new(),
        inflight: None,
        internal: VecDeque::new(),
        pin_queued: false,
        fetch_queued: false,
        fails: 0,
        reset_msgs: false,
        reset_auth: false,
        reported_ready: false,
        awaiting_proof: false,
    };
    c.activity("info", if initiator { "Connected to the daemon; starting key exchange" } else { "Connected to the daemon; waiting for its key exchange" }).await;
    if initiator {
        c.start_handshake().await?;
    }

    let mut msg_poll: Option<PollFut> = None;
    let mut auth_poll: Option<PollFut> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if c.reset_msgs {
            msg_poll = None;
            c.reset_msgs = false;
        }
        if c.reset_auth {
            auth_poll = None;
            c.reset_auth = false;
        }
        if msg_poll.is_none() && c.keys.is_some() {
            msg_poll = Some(c.poll_fut(true));
        }
        if auth_poll.is_none() {
            auth_poll = Some(c.poll_fut(false));
        }
        let can_take = c.inflight.is_none() && c.internal.is_empty();
        tokio::select! {
            r = poll_opt(&mut msg_poll) => { msg_poll = None; c.on_msgs(r).await?; }
            r = poll_opt(&mut auth_poll) => { auth_poll = None; c.on_auth(r).await?; }
            Some(o) = cmds.recv(), if can_take => { c.start_send(o).await; }
            _ = tick.tick() => { c.on_tick().await?; }
        }
    }
}

impl<'a> Conn<'a> {
    fn poll_fut(&self, msgs: bool) -> PollFut {
        let (http, token) = (self.http.clone(), self.token.clone());
        let (url, after) = if msgs { (self.msgs_url.clone(), self.msg_cur) } else { (self.auth_url.clone(), self.auth_cur) };
        Box::pin(async move { get_msgs(&http, &url, &token, after).await })
    }

    async fn activity(&self, level: &str, message: impl Into<String>) {
        let _ = self.events.try_send(FleetEvent::Activity(Activity { board: self.cfg.id.clone(), at_ms: now_ms(), level: level.into(), message: message.into() }));
    }

    async fn publish(&mut self) {
        let s = &mut self.p.snap;
        s.busy = self.inflight.is_some() || !self.internal.is_empty();
        s.pin = self.pin.as_str().into();
        s.next_seq = self.seq.next();
        s.sequence = self.seq.next().map_or(0, |n| n.saturating_sub(1));
        s.config_sha256 = self.p.known_sha.clone();
        emit(&self.events, &self.p.snap).await;
    }

    async fn poll_result(&mut self, r: Result<Vec<Msg>>) -> Result<Option<Vec<Msg>>> {
        match r {
            Ok(v) => {
                self.fails = 0;
                Ok(Some(v))
            }
            Err(e) => {
                if is_unauthorized(&e) {
                    return Err(e);
                }
                self.fails += 1;
                if self.fails >= 5 {
                    return Err(e);
                }
                sleep(Duration::from_millis(500 * u64::from(self.fails))).await;
                Ok(None)
            }
        }
    }

    

    
    async fn start_handshake(&mut self) -> Result<()> {
        self.msg_cur = latest(&self.http, &self.msgs_url, &self.token).await?;
        let (init, pending) = boardv2::initiate(&self.board_id, &self.id.secret, &self.id.public, &self.daemon_pk)?;
        let r = put(&self.http, &self.auth_url, &self.token, &B64.encode(&init)).await?;
        self.auth_cur = r["id"].as_i64().unwrap_or(self.auth_cur);
        self.pending = Some(pending);
        self.hs_at = Instant::now();
        self.last_rehs = Instant::now();
        self.reset_msgs = true;
        self.reset_auth = true;
        Ok(())
    }

    
    async fn on_new_key(&mut self) {
        self.hs_at = Instant::now();
        self.last_heard = Instant::now();
        if let Some(f) = self.inflight.take() {
            self.seq.abandon();
            reject(f.out, "The secure channel was renegotiated while this was in flight. Try again.");
        }
        
        self.reported_ready = false;
        if self.p.pinned_daemon.is_empty() {
            if self.p.enroll_secret.is_some() {
                self.awaiting_proof = true;
            } else {
                self.pin_daemon("Daemon identity pinned for this device on first use").await;
            }
        }
        self.p.snap.state = "syncing".into();
        self.p.snap.detail = if self.awaiting_proof {
            "Secure channel up; waiting for the agent's enrollment proof".into()
        } else {
            "Secure channel up; waiting for the daemon's status report".into()
        };
        self.activity("info", "Secure channel established").await;
        self.publish().await;
    }

    async fn pin_daemon(&mut self, why: &str) {
        let pk = B64.encode(&self.daemon_pk);
        self.p.pinned_daemon = pk.clone();
        let _ = self.events.send(FleetEvent::DaemonPinned { board: self.cfg.id.clone(), pubkey: pk }).await;
        let fp = &self.p.snap.daemon_fingerprint;
        self.activity("info", format!("{why} (fingerprint {})", &fp[..16.min(fp.len())])).await;
    }

    async fn check_enrollment(&mut self, st: &Value) -> Result<bool> {
        if st.get("daemon").map_or(true, |d| !d.is_object()) {
            return Ok(false);
        }
        let Some(secret) = self.p.enroll_secret.as_ref() else { return Ok(true) };
        let proof = st["daemon"]["enroll_proof"].as_str().unwrap_or("");
        if proof.is_empty() {
            return Err(anyhow!(
                "The agent on this pairing key did not send an enrollment proof, so it was not installed from this device's installer. Refusing to pin it; QCore will not send it any commands."
            ));
        }
        if !crate::enroll::verify(secret, &self.board_id, &self.daemon_pk, &self.id.public, proof) {
            return Err(anyhow!(
                "The agent on this pairing key sent an invalid enrollment proof (fingerprint {}). It is not the agent this device's installer created. Refusing to pin it.",
                &self.p.snap.daemon_fingerprint[..16.min(self.p.snap.daemon_fingerprint.len())]
            ));
        }
        self.awaiting_proof = false;
        self.pin_daemon("Agent proved it was installed from this device's installer; daemon identity pinned").await;
        Ok(true)
    }

    async fn resync(&mut self) -> Result<()> {
        if self.initiator {
            self.start_handshake().await
        } else if let Some(init) = self.last_init.clone() {
            self.answer(init).await
        } else {
            Ok(())
        }
    }

    async fn answer(&mut self, init: Vec<u8>) -> Result<()> {
        match boardv2::respond(&self.board_id, &self.id.secret, &self.id.public, &self.daemon_pk, &init, boardv2::Role::Controller) {
            Ok((payload, keys)) => {
                self.msg_cur = latest(&self.http, &self.msgs_url, &self.token).await?;
                put(&self.http, &self.auth_url, &self.token, &B64.encode(payload)).await?;
                self.keys = Some(keys);
                self.last_init = Some(init);
                self.reset_msgs = true;
                self.reset_auth = true;
                self.on_new_key().await;
            }
            Err(e) => self.activity("warn", format!("Ignored an unauthenticated key-exchange request: {e}")).await,
        }
        Ok(())
    }

    async fn on_auth(&mut self, r: Result<Vec<Msg>>) -> Result<()> {
        let Some(aa) = self.poll_result(r).await? else { return Ok(()) };
        let Some(top) = aa.iter().map(|m| m.id).max() else { return Ok(()) };
        
        if let Some(m) = aa.iter().filter(|m| m.sender_user_id == self.peer_id).max_by_key(|m| m.id) {
            if let Ok(body) = B64.decode(&m.body) {
                if self.initiator {
                    if let Some(h) = &self.pending {
                        match boardv2::finish(h, &self.board_id, &self.id.public, &self.daemon_pk, &body, boardv2::Role::Controller) {
                            Ok(k) => {
                                self.keys = Some(k);
                                self.pending = None;
                                self.reset_msgs = true;
                                self.auth_cur = self.auth_cur.max(top);
                                self.on_new_key().await;
                            }
                            Err(e) => self.activity("warn", format!("Ignored an unauthenticated key-exchange reply: {e}")).await,
                        }
                    }
                } else {
                    self.auth_cur = self.auth_cur.max(top);
                    self.answer(body).await?;
                }
            }
        }
        self.auth_cur = self.auth_cur.max(top);
        self.reset_auth = true;
        Ok(())
    }

    

    async fn on_msgs(&mut self, r: Result<Vec<Msg>>) -> Result<()> {
        let Some(mut ms) = self.poll_result(r).await? else { return Ok(()) };
        ms.sort_by_key(|m| m.id);
        let (mut cur, mut bad) = (self.msg_cur, 0u32);
        let mut good = Vec::new();
        if let Some(keys) = self.keys.as_mut() {
            for m in &ms {
                cur = cur.max(m.id);
                if m.sender_user_id != self.peer_id {
                    continue;
                }
                let v = B64.decode(&m.body).ok().and_then(|b| keys.open(&b).ok()).and_then(|raw| serde_json::from_slice::<Value>(&raw).ok());
                match v {
                    Some(v) => good.push(v),
                    None => bad += 1,
                }
            }
        }
        self.msg_cur = cur;
        let n = good.len();
        for v in good {
            self.on_daemon_message(v).await?;
        }
        if bad > 0 && n == 0 && self.hs_at.elapsed() > RESYNC_GAP {
            self.activity("warn", "Undecryptable traffic from the daemon; renegotiating the channel key").await;
            self.resync().await?;
        }
        Ok(())
    }

    async fn on_daemon_message(&mut self, v: Value) -> Result<()> {
        self.last_heard = Instant::now();
        self.p.snap.last_update_ms = now_ms();
        if self.awaiting_proof {
            match v.get("status") {
                Some(st) => {
                    if !self.check_enrollment(st).await? {
                        return Ok(());
                    }
                }
                None => return Ok(()),
            }
        }
        match v["type"].as_str() {
            Some("ack") => self.on_ack(&v).await,
            Some("events") => self.on_events(&v).await,
            _ => {
                if let Some(st) = v.get("status") {
                    self.apply_status(st, v.get("log"), false).await;
                    self.check_drift();
                    self.publish().await;
                }
            }
        }
        Ok(())
    }

    async fn on_events(&mut self, v: &Value) {
        for e in v["events"].as_array().unwrap_or(&vec![]) {
            self.p.snap.events.push(e.clone());
            let level = if e["kind"].as_str().is_some_and(|k| k.contains("error") || k == "backoff") { "warn" } else { "info" };
            let text = format!("{}: {} {}", e["source"].as_str().unwrap_or("daemon"), e["kind"].as_str().unwrap_or(""), e["detail"].as_str().unwrap_or(""));
            self.activity(level, text.trim().to_string()).await;
        }
        let n = self.p.snap.events.len();
        if n > MAX_EVENTS {
            self.p.snap.events.drain(..n - MAX_EVENTS);
        }
        self.publish().await;
    }

    async fn apply_status(&mut self, st: &Value, log: Option<&Value>, from_ack: bool) {
        self.p.snap.status = st.clone();
        self.p.snap.daemon = st["daemon"].clone();
        if let Some(l) = log {
            if !l.is_null() {
                self.p.snap.log = log_lines(l);
            }
        }
        if let Some(r) = PinReport::from_daemon(&st["daemon"]) {
            self.pin = Pin::classify(&r, &self.my_fp);
            self.p.snap.pinned_fingerprint = r.fingerprint.clone();
            if !from_ack {
                self.seq.observe_status(&r);
            }
            if self.pin == Pin::Unpinned && !self.pin_queued {
                self.pin_queued = true;
                self.internal.push_back(Outbound { kind: OutKind::Command(Command::Status), reply: None, tries: 0 });
                self.activity("info", "No controller is pinned on the daemon yet; pinning this controller").await;
            }
            if self.pin != Pin::Unpinned {
                self.pin_queued = false;
            }
            if !self.reported_ready {
                self.reported_ready = true;
                self.p.snap.state = "ready".into();
                self.p.snap.detail = String::new();
                self.activity("info", "Daemon is online").await;
            }
            if self.pin == Pin::Foreign {
                self.p.snap.detail = "This daemon is pinned to a different controller key".into();
            } else if self.p.snap.state == "ready" {
                self.p.snap.detail = String::new();
            }
        }
    }

    
    
    fn check_drift(&mut self) {
        let Some(h) = self.p.snap.status["daemon"]["desired_sha256"].as_str().map(str::to_owned) else {
            self.p.snap.in_sync = None;
            return;
        };
        let known = self.p.known_sha.as_deref();
        self.p.snap.in_sync = Some(known == Some(h.as_str()));
        let busy_with_push = self.inflight.as_ref().is_some_and(|f| matches!(f.out.kind, OutKind::Configure { .. }));
        if known != Some(h.as_str()) && self.pin == Pin::Mine && !self.fetch_queued && !busy_with_push {
            self.fetch_queued = true;
            self.internal.push_back(Outbound { kind: OutKind::Command(Command::GetConfig), reply: None, tries: 0 });
        }
    }

    async fn on_ack(&mut self, v: &Value) {
        let ack = AckInfo::from_value(v);
        if let Some(st) = v.get("status") {
            self.apply_status(st, v.get("log"), true).await;
        }
        let mine = match (&self.inflight, ack.seq) {
            (Some(f), Some(s)) => s == f.seq,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if !mine {
            self.publish().await;
            return;
        }
        let f = self.inflight.take().expect("checked above");
        self.seq.observe_ack(ack.next_seq);
        let (kind, tries) = (f.out.kind.clone(), f.out.tries);

        match ack.code.as_deref() {
            Some("stale_seq") | Some("seq_zero_required") if tries < 2 => {
                self.activity("info", format!("Sequence resynchronised (daemon expects {})", ack.next_seq.map_or("?".into(), |n| n.to_string()))).await;
                let mut o = f.out;
                o.tries += 1;
                self.start_send(o).await;
                return;
            }
            Some("wrong_signer") => {
                self.pin = Pin::Foreign;
                self.p.snap.detail = "This daemon is pinned to a different controller key".into();
                self.finish(f.out, Err(FOREIGN.to_string())).await;
                return;
            }
            _ => {}
        }

        if matches!(kind, OutKind::Configure { .. }) && ack.applied {
            if let Some(h) = &ack.desired_sha256 {
                self.p.known_sha = Some(h.clone());
            }
        }
        if matches!(kind, OutKind::Command(Command::GetConfig)) {
            self.fetch_queued = false;
            if let (Some(cfg), Some(h)) = (&ack.config, &ack.desired_sha256) {
                let arr = |k: &str| cfg[k].as_array().cloned().unwrap_or_default();
                self.p.known_sha = Some(h.clone());
                let _ = self.events.send(FleetEvent::Config { board: self.cfg.id.clone(), server: arr("server"), client: arr("client"), sha256: h.clone() }).await;
            }
        }
        self.check_drift();
        let res = if ack.applied || ack.ok { Ok(ack) } else { Ok(ack) };
        self.finish(f.out, res).await;
    }

    async fn finish(&mut self, o: Outbound, res: Result<AckInfo, String>) {
        if o.reply.is_none() {
            if let Err(e) = &res {
                self.activity("warn", format!("Automatic request failed: {e}")).await;
            } else if let Ok(a) = &res {
                if !a.errors.is_empty() {
                    self.activity("warn", format!("Automatic request reported: {}", a.summary())).await;
                }
            }
        }
        if let Some(tx) = o.reply {
            let _ = tx.send(res);
        }
        self.publish().await;
    }

    

    fn preflight(&self) -> Result<(), String> {
        if self.keys.is_none() {
            return Err(format!("The secure channel to {} is not established yet.", self.cfg.id));
        }
        if self.awaiting_proof {
            return Err(format!("{} has not proved its enrollment yet; nothing is sent to it until it does.", self.cfg.id));
        }
        match self.pin {
            Pin::Foreign => Err(FOREIGN.to_string()),
            Pin::Unknown => Err(format!("{} has not sent its first status report yet. Try again in a moment.", self.cfg.id)),
            _ => Ok(()),
        }
    }

    async fn start_send(&mut self, o: Outbound) {
        if let Err(m) = self.preflight() {
            return self.finish(o, Err(m)).await;
        }
        let Some(seq) = self.seq.reserve() else {
            return self.finish(o, Err("The daemon's sequence number is not known yet.".into())).await;
        };
        match self.transmit(seq, &o.kind).await {
            Ok(()) => self.inflight = Some(InFlight { seq, out: o, sent_at: Instant::now() }),
            Err(e) => {
                self.seq.abandon();
                let m = human_error(&e);
                return self.finish(o, Err(m)).await;
            }
        }
        self.publish().await;
    }

    async fn transmit(&mut self, seq: u64, kind: &OutKind) -> Result<()> {
        let doc = match kind {
            OutKind::Command(c) => Document { seq, commands: vec![c.clone()], ..Default::default() },
            OutKind::Configure { server, client } => Document { seq, server: Some(Value::Array(server.clone())), client: Some(Value::Array(client.clone())), commands: vec![] },
        };
        let payload = serde_json::to_vec(&doc)?;
        let sig = self.id.sign_command(&self.daemon_pk, &payload)?;
        
        let payload_json = std::str::from_utf8(&payload)?;
        let envelope = format!(r#"{{"payload":{payload_json},"pubkey":"{}","sig":"{}"}}"#, self.id.public_b64(), B64.encode(sig));
        let keys = self.keys.as_mut().ok_or_else(|| anyhow!("no channel key"))?;
        let enc = keys.seal(envelope.as_bytes())?;
        put(&self.http, &self.msgs_url, &self.token, &B64.encode(enc)).await?;
        Ok(())
    }

    async fn on_outbound_timeout(&mut self) {
        if self.inflight.as_ref().is_some_and(|f| f.sent_at.elapsed() > ACK_TIMEOUT) {
            let f = self.inflight.take().expect("checked");
            self.seq.abandon();
            self.finish(f.out, Err("No acknowledgement from the daemon within 25 seconds. It may be busy or offline; the change might still be applied.".into())).await;
        }
    }

    async fn on_tick(&mut self) -> Result<()> {
        self.on_outbound_timeout().await;
        if self.inflight.is_none() && self.keys.is_some() && !self.awaiting_proof && matches!(self.pin, Pin::Mine | Pin::Unpinned) {
            if let Some(o) = self.internal.pop_front() {
                self.start_send(o).await;
            }
        }
        if self.initiator && self.last_heard.elapsed() > SILENCE_REHANDSHAKE && self.last_rehs.elapsed() > SILENCE_REHANDSHAKE {
            self.activity("warn", "No traffic from the daemon for a while; restarting the key exchange").await;
            self.start_handshake().await?;
        } else if self.initiator && self.keys.is_none() && self.hs_at.elapsed() > RESYNC_GAP && self.last_rehs.elapsed() > RESYNC_GAP {
            self.start_handshake().await?;
        }
        Ok(())
    }
}

const FOREIGN: &str = "This daemon is pinned to a different controller key, so it will ignore commands from this controller. Restore the original controller's backup, or delete controller.json in the daemon's state directory and restart the daemon to pin this controller.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_accepts_string_or_array_and_caps_length() {
        assert_eq!(log_lines(&json!("a\nb\n")), vec!["a", "b"]);
        assert_eq!(log_lines(&json!(["x", "y"])), vec!["x", "y"]);
        assert!(log_lines(&json!(null)).is_empty());
        let big = (0..MAX_LOG_LINES + 50).map(|i| i.to_string()).collect::<Vec<_>>().join("\n");
        let l = log_lines(&json!(big));
        assert_eq!(l.len(), MAX_LOG_LINES);
        assert_eq!(l.last().unwrap(), &(MAX_LOG_LINES + 49).to_string());
    }

    #[test]
    fn certificate_failures_are_named_not_called_unreachable() {
        let tls = rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature);
        let wrapped = std::io::Error::new(std::io::ErrorKind::Other, std::io::Error::new(std::io::ErrorKind::InvalidData, tls));
        let msg = human_error(&anyhow::Error::from(wrapped));
        assert!(msg.contains("pinned QCtrl CA did not issue"), "{msg}");
    }

    #[test]
    fn pairing_key_validation() {
        assert!(valid_pairing_key("0123456789abcdefABCDEF0123456789"));
        assert!(!valid_pairing_key("0123456789abcdef"));
        assert!(!valid_pairing_key("zz23456789abcdefABCDEF0123456789"));
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        let hx = |b: [u8; 32]| hex::encode(b);
        assert_eq!(hx(hmac_sha256(&[0x0b; 20], b"Hi There")), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(hx(hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(hx(hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    #[test]
    fn room_id_matches_what_the_control_plane_derives() {
        assert_eq!(derive_room_id("0123456789abcdef0123456789abcdef"), "9a5dff44-038c-d484-dd80-c04bc0928dec");
        assert_eq!(derive_room_id("  0123456789abcdef0123456789abcdef \n"), "9a5dff44-038c-d484-dd80-c04bc0928dec");
        assert!(is_room_id(&derive_room_id("anything")));
    }

    #[test]
    fn room_ids_are_validated_before_they_reach_a_url() {
        assert!(is_room_id("9a5dff44-038c-d484-dd80-c04bc0928dec"));
        for bad in ["", "../../v1/users", "9a5dff44-038c-d484-dd80-c04bc0928de", "9a5dff44-038c-d484-dd80-c04bc0928dec/x", "9a5dff44038cd484dd80c04bc0928dec0000", "9a5dff44-038c-d484-dd80-c04bc0928deg"] {
            assert!(!is_room_id(bad), "{bad}");
        }
    }

    async fn stub_api(login: u16, delete: u16) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_end, len) = loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 { return; }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                            let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                            break (i + 4, len);
                        }
                    };
                    while buf.len() < head_end + len {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 { break; }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    log.lock().unwrap().push(head.clone());
                    let first = head.lines().next().unwrap_or_default().to_string();
                    let (status, body) = if first.starts_with("POST /v1/challenge") {
                        (201, r#"{"challenge_id":"c1","nonce":"bm9uY2U="}"#.to_string())
                    } else if first.starts_with("PUT /v1/login") {
                        (login, r#"{"access_token":"tok123","user_id":"u1"}"#.to_string())
                    } else if first.starts_with("DELETE /v1/boards/") {
                        (delete, String::new())
                    } else {
                        (500, String::new())
                    };
                    let reply = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });
        (base, seen)
    }

    async fn test_identity(tag: &str) -> ControllerIdentity {
        let dir = std::env::temp_dir().join(format!("qcore-test-{tag}-{}", std::process::id()));
        ControllerIdentity::load_or_create(&dir).await.unwrap()
    }

    fn cfg_for(base: &str) -> BoardConfig {
        BoardConfig { id: "lab".into(), api_base: base.into(), access_code: "0123456789abcdef0123456789abcdef".into(), daemon_pubkey: String::new(), api_key: Some("KEY-123".into()), poll_ms: 1000, server_configs: vec![], client_configs: vec![], config_sha256: None, enroll_secret: String::new() }
    }

    #[tokio::test]
    async fn destroy_room_sends_an_authenticated_delete_for_the_room_id() {
        let id = test_identity("del").await;
        let (base, seen) = stub_api(200, 204).await;
        let room = "11111111-2222-3333-4444-555555555555";
        assert_eq!(destroy_room(&cfg_for(&base), &id, Some(room)).await, Ok(RoomRemoval::Destroyed));
        let reqs = seen.lock().unwrap().clone();
        let del = reqs.iter().find(|r| r.starts_with("DELETE ")).expect("a DELETE was sent").to_ascii_lowercase();
        assert!(del.starts_with(&format!("delete /v1/boards/{room} ")), "{del}");
        assert!(del.contains("authorization: bearer tok123"), "{del}");
        assert!(del.contains("x-api-key: key-123"), "{del}");
        assert!(!reqs.iter().any(|r| r.starts_with("PUT /v1/register") || r.contains("/v1/join")), "must never register or join while removing");
    }

    #[tokio::test]
    async fn destroy_room_falls_back_to_the_derived_id_and_ignores_a_malformed_one() {
        let id = test_identity("derive").await;
        let (base, seen) = stub_api(200, 204).await;
        assert_eq!(destroy_room(&cfg_for(&base), &id, Some("../../v1/users")).await, Ok(RoomRemoval::Destroyed));
        assert_eq!(destroy_room(&cfg_for(&base), &id, None).await, Ok(RoomRemoval::Destroyed));
        let dels: Vec<String> = seen.lock().unwrap().iter().filter(|r| r.starts_with("DELETE ")).map(|r| r.lines().next().unwrap().to_string()).collect();
        assert_eq!(dels.len(), 2);
        for d in dels {
            assert_eq!(d, "DELETE /v1/boards/9a5dff44-038c-d484-dd80-c04bc0928dec HTTP/1.1");
        }
    }

    #[tokio::test]
    async fn destroy_room_treats_404_as_already_gone_and_reports_real_failures() {
        let id = test_identity("fail").await;
        let room = Some("11111111-2222-3333-4444-555555555555");
        let (base, _) = stub_api(200, 404).await;
        assert_eq!(destroy_room(&cfg_for(&base), &id, room).await, Ok(RoomRemoval::AlreadyGone));
        let (base, _) = stub_api(200, 403).await;
        let e = destroy_room(&cfg_for(&base), &id, room).await.unwrap_err();
        assert!(e.contains("403"), "{e}");
        let (base, _) = stub_api(200, 500).await;
        assert!(destroy_room(&cfg_for(&base), &id, room).await.unwrap_err().contains("500"));
        let (base, seen) = stub_api(401, 204).await;
        let e = destroy_room(&cfg_for(&base), &id, room).await.unwrap_err();
        assert!(e.contains("does not know this controller"), "{e}");
        assert!(!seen.lock().unwrap().iter().any(|r| r.starts_with("DELETE ")));
        assert!(destroy_room(&cfg_for("http://127.0.0.1:9"), &id, room).await.unwrap_err().contains("Cannot reach"));
    }

    #[tokio::test]
    #[ignore]
    async fn live_room_destroy_roundtrip() {
        let (Ok(url), Ok(key)) = (std::env::var("QCTRL_LIVE_URL"), std::env::var("QCTRL_LIVE_KEY")) else { panic!("set QCTRL_LIVE_URL and QCTRL_LIVE_KEY") };
        let id = test_identity("live").await;
        let mut code = [0u8; 16];
        rand::fill(&mut code);
        let mut cfg = cfg_for(&url);
        cfg.api_key = Some(key);
        cfg.access_code = hex::encode(code);
        let (http, base) = api_client(&cfg).unwrap();
        let (token, _) = sign_in(&http, &base, &id, &cfg.access_code).await.unwrap();
        let join = |t: String| { let (h, b, c) = (http.clone(), base.clone(), cfg.access_code.clone()); async move { json_of(h.put(format!("{b}/v1/join")).bearer_auth(t).json(&json!({ "code": c }))).await } };
        let v = join(token.clone()).await.unwrap();
        let room = v["board_id"].as_str().unwrap().to_string();
        assert_eq!(room, derive_room_id(&cfg.access_code), "local derivation must equal the server's");
        assert_eq!(destroy_room(&cfg, &id, Some(&room)).await, Ok(RoomRemoval::Destroyed));
        assert_eq!(destroy_room(&cfg, &id, Some(&room)).await, Ok(RoomRemoval::AlreadyGone));
        let again = join(token).await.unwrap();
        assert_eq!(again["board_id"].as_str().unwrap(), room, "the id is free to use again");
        assert_eq!(again["peers"].as_array().unwrap().len(), 0);
        assert_eq!(destroy_room(&cfg, &id, None).await, Ok(RoomRemoval::Destroyed));
    }
}
