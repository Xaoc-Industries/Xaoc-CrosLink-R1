mod board;
mod boardv2;
pub(crate) mod config;
mod control;
mod enroll;
mod logfile;
mod netinfo;
mod report;
mod spec;
mod tunnels;

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use board::{is_unauthorized, Channel, Identity};
use config::{Config, MANDATORY_CONF_PATH};
use control::{code_of, coded, Controller};
use logfile::LogFile;
use report::{Rates, PROTOCOL};
use serde_json::{json, Value};
use spec::{check_commands, read_only, validate, Command, Document, State};
use std::{
    collections::hash_map::DefaultHasher,
    fs,
    hash::{Hash, Hasher},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tunnels::{Events, Manager};

pub use control::sign_cli;


const MAX_FAILS: u32 = 5;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_stop_handlers() -> Result<()> {
    for sig in [libc::SIGTERM, libc::SIGINT] {
        if unsafe { libc::signal(sig, on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t) } == libc::SIG_ERR {
            anyhow::bail!("could not install handler for signal {sig}: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}


pub(super) fn stopped() -> bool {
    STOP.load(Ordering::SeqCst)
}


pub(super) fn sleep_interruptible(d: Duration) -> bool {
    let end = Instant::now() + d;
    loop {
        if stopped() {
            return false;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        std::thread::sleep((end - now).min(Duration::from_millis(100)));
    }
}

fn log(msg: &str) {
    eprintln!("[qnyxd] {msg}");
    crate::log_message(&format!("[qnyxd] {msg}"));
}

fn load_state(cfg: &Config) -> State {
    match fs::read(cfg.state_dir.join("desired.json")) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            log(&format!("ignoring unreadable desired.json: {e}"));
            State::default()
        }),
        Err(_) => State::default(),
    }
}

fn save_state(cfg: &Config, st: &State) -> Result<()> {
    let tmp = cfg.state_dir.join(".desired.json.tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(st)?)?;
    f.sync_all()?;
    fs::rename(tmp, cfg.state_dir.join("desired.json"))?;
    Ok(())
}

struct Daemon {
    cfg: Arc<Config>,
    mgr: Manager,
    state: State,
    controller: Controller,
    logfile: LogFile,
    my_pub: Vec<u8>,
    started: Instant,
    started_unix: u64,
    sessions: u64,
    rates: Rates,
    desired: Value,
    desired_sha: String,
    enroll_secret: Option<zeroize::Zeroizing<Vec<u8>>>,
    rebuild: bool,
}

struct BoardInfo {
    peer: Vec<u8>,
    board_id: String,
    skipped: u64,
    epoch: u64,
    handshake_age_secs: u64,
    initiator: bool,
}

impl BoardInfo {
    fn of(ch: &Channel) -> Self {
        BoardInfo { peer: ch.peer_key().to_vec(), board_id: ch.board_id().to_string(), skipped: ch.skipped, epoch: ch.epoch, handshake_age_secs: ch.handshake_age_secs(), initiator: ch.initiator() }
    }
}

fn unix_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

impl Daemon {
    fn refresh_desired(&mut self) {
        self.desired_sha = self.state.sha256();
        self.desired = report::desired(&self.state, &self.desired_sha);
    }

    fn status(&mut self, b: &BoardInfo) -> Value {
        let mut v = self.mgr.status();
        v["interfaces"] = netinfo::report();
        report::enrich(&mut v, &self.state, &mut self.rates);
        let controller = self.controller.summary();
        let pinned = controller["pinned"].as_bool().unwrap_or(false);
        v["issues"] = json!(report::issues(&v, &self.state, b.skipped, pinned));
        v["desired"] = self.desired.clone();
        v["daemon"] = json!({
            "protocol": PROTOCOL,
            "pubkey": B64.encode(&self.my_pub),
            "pubkey_sha256": report::sha256_hex(&self.my_pub),
            "version": env!("CARGO_PKG_VERSION"),
            "pid": std::process::id(),
            "uptime_secs": self.started.elapsed().as_secs(),
            "started_unix": self.started_unix,
            "time_unix_ms": unix_ms(),
            "host": report::host(),
            "api_base": self.cfg.api_base,
            "limits": {
                "status_interval_secs": self.cfg.status_interval_secs,
                "poll_interval_ms": self.cfg.poll_interval_ms,
                "max_message_bytes": self.cfg.max_message_bytes,
                "event_buffer": self.cfg.event_buffer,
                "log_max_lines": self.cfg.log_max_lines,
            },
            "controller": controller,
            "next_seq": self.controller.next_seq(),
            "desired_sha256": self.desired_sha,
            "board_sessions": self.sessions,
            "board_skipped_messages": b.skipped,
            "board": {
                "epoch": b.epoch,
                "initiator": b.initiator,
                "handshake_age_secs": b.handshake_age_secs,
            },
        });
        if let Some(secret) = &self.enroll_secret {
            v["daemon"]["enroll_proof"] = json!(hex::encode(enroll::proof(secret, &b.board_id, &self.my_pub, &b.peer)));
        }
        v
    }

    fn authenticate(&mut self, plaintext: &[u8], seen_seq: &mut Option<u64>, session_peer: &[u8]) -> Result<Document> {
        if plaintext.len() > self.cfg.max_message_bytes {
            return Err(coded("too_large", "message too large"));
        }
        let auth = self.controller.authenticate(&self.my_pub, plaintext, &board::verify_command, session_peer)?;
        let doc: Document = serde_json::from_slice(&auth.payload)
            .map_err(|e| coded("invalid_document", format!("invalid JSON document: {e}")))?;
        *seen_seq = doc.seq;
        if self.controller.accept_seq(&auth, doc.seq)? {
            log("controller key pinned (seq 0, signed by the key that authenticated the board handshake); only this key is accepted from now on");
        }
        Ok(doc)
    }

    fn apply(&mut self, doc: &Document) -> Result<(Vec<String>, Vec<String>)> {
        check_commands(&doc.commands)?;
        if let Some(Command::RotateController { pubkey, sig }) = doc.commands.first() {
            if doc.server.is_some() || doc.client.is_some() {
                return Err(coded("rotate_alone", "rotate_controller cannot be combined with configuration changes"));
            }
            let new_key = spec::decode_key(pubkey, "pubkey")?;
            let new_sig = B64.decode(sig.trim()).map_err(|e| coded("bad_signature", format!("sig is not valid base64 ({e})")))?;
            let configured = match &self.cfg.controller_pubkey {
                Some(k) => Some(spec::decode_key(k, "controller_pubkey")?),
                None => None,
            };
            self.controller.rotate(&new_key, &new_sig, &self.my_pub, configured.as_deref(), &board::verify_command)?;
            self.rebuild = true;
            let fp = report::sha256_hex(&new_key);
            log(&format!("controller rotated: only the new controller {fp} is accepted from now on; rebuilding the board session"));
            return Ok((vec![format!("controller rotated to {fp}")], Vec::new()));
        }
        let (mut changes, mut errors) = (Vec::new(), Vec::new());
        let reads_only = doc.server.is_none() && doc.client.is_none() && !doc.commands.is_empty() && read_only(&doc.commands);
        if !reads_only {
            let new_state = self.state.merged(doc);
            let plan = validate(&new_state, &self.cfg)?;
            let rep = self.mgr.apply(&plan);
            self.state = new_state;
            self.refresh_desired();
            if let Err(e) = save_state(&self.cfg, &self.state) {
                log(&format!("could not persist desired state: {e:#}"));
            }
            changes = rep.changes;
            errors = rep.errors;
        }
        for c in &doc.commands {
            match self.mgr.command(c) {
                Ok(m) => changes.push(m),
                Err(e) => errors.push(format!("{c:?}: {e:#}")),
            }
        }
        Ok((changes, errors))
    }

    fn reply(&mut self, plaintext: &[u8], b: &BoardInfo) -> Value {
        let mut seen = None;
        let doc = match self.authenticate(plaintext, &mut seen, &b.peer) {
            Ok(d) => d,
            Err(e) => {
                log(&format!("rejected message: {e:#}"));
                let status = self.status(b);
                return json!({
                    "type": "ack", "protocol": PROTOCOL, "seq": seen, "ok": false, "applied": false,
                    "code": code_of(&e), "errors": [format!("{e:#}")],
                    "next_seq": self.controller.next_seq(), "desired_sha256": self.desired_sha,
                    "status": status,
                });
            }
        };
        let wants_config = doc.commands.iter().any(|c| matches!(c, Command::GetConfig));
        let r = self.apply(&doc);
        let (status, logs) = (self.status(b), self.logfile.snapshot());
        let mut ack = match r {
            Ok((changes, errors)) => {
                log(&format!("applied seq {:?}: {} change(s), {} error(s)", doc.seq, changes.len(), errors.len()));
                json!({
                    "type": "ack", "protocol": PROTOCOL, "seq": doc.seq, "ok": errors.is_empty(), "applied": true,
                    "code": if errors.is_empty() { Value::Null } else { json!("applied_with_errors") },
                    "changes": changes, "errors": errors,
                })
            }
            Err(e) => {
                log(&format!("rejected command: {e:#}"));
                json!({
                    "type": "ack", "protocol": PROTOCOL, "seq": doc.seq, "ok": false, "applied": false,
                    "code": code_of(&e), "errors": [format!("{e:#}")],
                })
            }
        };
        ack["next_seq"] = json!(self.controller.next_seq());
        ack["desired_sha256"] = json!(self.desired_sha);
        ack["status"] = status;
        ack["log"] = json!(logs);
        if wants_config && ack["applied"] == true {
            ack["config"] = self.state.config_json();
        }
        ack
    }
}

struct Link {
    fails: u32,
    epoch: u64,
    last_status: Instant,
    log_digest: u64,
}

fn digest(s: &Option<String>) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn send(ch: &mut Channel, l: &mut Link, v: &Value, what: &str) {
    if let Err(e) = ch.send(v.to_string().as_bytes()) {
        l.fails += 1;
        log(&format!("{what} send failed: {e:#}"));
    }
}

fn step(d: &mut Daemon, ch: &mut Channel, ev: &Events, l: &mut Link, every: Duration) -> bool {
    let msgs = match ch.poll() {
        Ok(m) => m,
        Err(e) => {
            l.fails += 1;
            log(&format!("board poll failed ({}/{MAX_FAILS}): {e:#}", l.fails));
            return l.fails >= MAX_FAILS || is_unauthorized(&e);
        }
    };
    l.fails = 0;
    if !ch.ready() {
        return false;
    }
    for m in &msgs {
        let info = BoardInfo::of(ch);
        let r = d.reply(m, &info);
        send(ch, l, &r, "ack");
        if d.rebuild {
            d.rebuild = false;
            return true;
        }
    }
    let evs = ev.drain();
    let had_events = !evs.is_empty();
    if had_events {
        send(ch, l, &json!({ "type": "events", "protocol": PROTOCOL, "events": evs }), "event");
    }
    let fresh_handshake = l.epoch != ch.epoch;
    if fresh_handshake || had_events || l.last_status.elapsed() >= every {
        l.epoch = ch.epoch;
        l.last_status = Instant::now();
        let info = BoardInfo::of(ch);
        let status = d.status(&info);
        let logs = d.logfile.snapshot();
        let dg = digest(&logs);
        let mut msg = json!({ "type": "status", "protocol": PROTOCOL, "next_seq": d.controller.next_seq(), "status": status });
        if fresh_handshake || dg != l.log_digest {
            msg["log"] = json!(logs);
            l.log_digest = dg;
        }
        send(ch, l, &msg, "status");
    }
    l.fails >= MAX_FAILS
}

#[cfg(test)]
pub(crate) fn exec_flag_problem_for_test(p: &std::path::Path) -> Option<String> {
    tunnels::exec_flag_problem(p)
}

#[cfg(test)]
pub(crate) fn config_for_test(p: &std::path::Path) -> Result<(String, Option<Vec<u8>>)> {
    let c = Config::load(p)?;
    Ok((c.access_code()?, c.enroll_secret()?.map(|s| s.to_vec())))
}

pub fn run(cfg_path: Option<PathBuf>) -> Result<()> {
    amain(cfg_path)
}

fn amain(cfg_path: Option<PathBuf>) -> Result<()> {
    let path = cfg_path.unwrap_or_else(|| PathBuf::from(MANDATORY_CONF_PATH));
    let cfg = Arc::new(Config::load(&path)?);
    crate::set_log_path(cfg.log_path.clone());
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&cfg.state_dir)?;
    log(&format!("using API base: {}", cfg.api_base));
    if !cfg.api_base.starts_with("https://") && !cfg.api_base.contains("127.0.0.1") {
        log("WARNING: api_base is not https and not loopback");
    }

    let identity = Identity::load_or_create(&cfg.state_dir)?;
    log(&format!("daemon identity pubkey (b64): {}", identity.pubkey_b64()));
    log(&format!("daemon identity fingerprint (sha256, compare with QCore before pairing): {}", report::sha256_hex(identity.pubkey_bytes())));
    let controller = Controller::load(&cfg.state_dir)?;
    log(&format!("controller: {}", controller.summary()));
    let enroll_secret = cfg.enroll_secret()?;
    if enroll_secret.is_some() {
        log("enrollment secret present: this agent will prove to its controller that it was installed from the controller's installer");
    }

    let events = Events::new(cfg.event_buffer);
    let state = load_state(&cfg);
    let mut d = Daemon {
        cfg: cfg.clone(),
        mgr: Manager::new(cfg.clone(), events.clone()),
        state,
        controller,
        logfile: LogFile::new(cfg.log_path.clone(), cfg.log_max_lines),
        my_pub: identity.pubkey_bytes().to_vec(),
        started: Instant::now(),
        started_unix: unix_ms() as u64 / 1000,
        sessions: 0,
        rates: Rates::default(),
        desired: Value::Null,
        desired_sha: String::new(),
        enroll_secret,
        rebuild: false,
    };
    d.refresh_desired();
    if !d.state.is_empty() {
        match validate(&d.state, &cfg) {
            Ok(plan) => {
                let rep = d.mgr.apply(&plan);
                log(&format!("restored last desired state ({} change(s), {} error(s))", rep.changes.len(), rep.errors.len()));
                for e in &rep.errors {
                    log(&format!("restore error: {e}"));
                }
            }
            Err(e) => log(&format!("persisted state no longer valid, not applied: {e:#}")),
        }
    }

    install_stop_handlers()?;

    
    let period = Duration::from_millis(cfg.poll_interval_ms);
    let mut next_tick = Instant::now();
    let every = Duration::from_secs(cfg.status_interval_secs);
    let mut backoff = 2u64;

    'run: loop {
        log("connecting to board auth channel");
        if stopped() {
            break;
        }
        let pinned = d.controller.pinned_key();
        let origin = d.controller.origin_key();
        let est = Channel::establish(&cfg, &identity, pinned.as_deref(), origin.as_deref());
        if stopped() {
            break;
        }
        let mut ch = match est {
            Ok(c) => c,
            Err(e) => {
                log(&format!("board connect failed: {e:#} (retry in {backoff}s)"));
                if !sleep_interruptible(Duration::from_secs(backoff)) {
                    break;
                }
                backoff = (backoff * 2).min(300);
                continue;
            }
        };
        log("board session up; handshakes are served in place");
        d.sessions += 1;
        backoff = 2;
        let mut l = Link { fails: 0, epoch: 0, last_status: Instant::now(), log_digest: 0 };
        loop {
            if !sleep_interruptible(next_tick.saturating_duration_since(Instant::now())) {
                break 'run;
            }
            next_tick = Instant::now() + period;
            if let Err(e) = d.logfile.trim() {
                log(&format!("log trim failed: {e:#}"));
            }
            if step(&mut d, &mut ch, &events, &mut l, every) {
                log("board session unusable; rebuilding it from scratch");
                break;
            }
        }
    }

    log("shutting down: stopping tunnels (a full-tunnel kill switch stays armed)");
    d.mgr.shutdown();
    Ok(())
}