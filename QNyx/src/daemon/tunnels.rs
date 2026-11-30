use super::config::Config;
use super::netinfo;
use super::spec::{Cidr, Client, Command, Plan, Server, ML_DSA_87_PUB_SIZE};
use crate::{
    allocate_tun, arm_kill_switch, configure_interface, disarm_kill_switch, handle_connection, handle_connection_abortable,
    log_message, log_timestamp, pin_host_route, set_default_via_tunnel, set_ipv4_forwarding,
    teardown_link, teardown_session, KexSlot, PendingSet, Session, SessionMap,
    APPROVED_KEYS_REFRESH, RECONNECT_BACKOFF_MAX_SECS, RECONNECT_BACKOFF_MIN_SECS,
    RECONNECT_STABLE_SECS,
};
use crate::keystate::KeyState;
use crate::leases::LeaseStore;
use crate::pqcrypto::{load_approved_keys, ml_kem_client, ml_kem_server, ApprovedKey, ServerKexResult};
use anyhow::{bail, Context, Result};
use crossbeam::channel::{bounded, Receiver, RecvTimeoutError};
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs,
    io::{Read, Write},
    net::{IpAddr, TcpListener},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const STOP_JOIN_TIMEOUT: Duration = Duration::from_secs(15);
const LINK_SETTLE: Duration = Duration::from_millis(1500);
const KEX_FAIL_BACKOFF_START: u64 = 5;
const KEX_FAIL_BACKOFF_MAX: u64 = 300;


const EXEC_TIMEOUT: Duration = Duration::from_secs(20);


const EXEC_OUTPUT_CAP: usize = 16 * 1024;

pub const EXEC_FLAG: &str = "/etc/qnyx/exec";

pub fn exec_flag_problem(path: &Path) -> Option<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Some(format!("{} does not exist", path.display())),
    };
    if !m.file_type().is_file() {
        return Some(format!("{} is not a regular file", path.display()));
    }
    if m.uid() != unsafe { libc::geteuid() } {
        return Some(format!("{} is not owned by the daemon user", path.display()));
    }
    if m.permissions().mode() & 0o022 != 0 {
        return Some(format!("{} is writable by group or others", path.display()));
    }
    match fs::read(path) {
        Ok(b) if b == b"1" => None,
        Ok(_) => Some(format!("{} does not contain exactly the single byte '1'", path.display())),
        Err(e) => Some(format!("{} cannot be read: {e}", path.display())),
    }
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn secs(i: Option<Instant>) -> Value {
    match i {
        Some(t) => json!(t.elapsed().as_secs()),
        None => Value::Null,
    }
}

fn iface_stats(iface: &str) -> Value {
    let rd = |n: &str| {
        fs::read_to_string(format!("/sys/class/net/{iface}/statistics/{n}"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    json!({
        "rx_bytes": rd("rx_bytes"), "tx_bytes": rd("tx_bytes"),
        "rx_packets": rd("rx_packets"), "tx_packets": rd("tx_packets"),
        "rx_dropped": rd("rx_dropped"), "tx_dropped": rd("tx_dropped"),
    })
}

#[derive(Clone)]
pub struct Events {
    q: Arc<Mutex<VecDeque<Value>>>,
    cap: usize,
}

impl Events {
    pub fn new(cap: usize) -> Self {
        Events { q: Arc::new(Mutex::new(VecDeque::new())), cap: cap.max(16) }
    }
    pub fn push(&self, source: &str, kind: &str, detail: impl Into<String>) {
        let mut q = lk(&self.q);
        if q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back(json!({ "ts": log_timestamp(), "source": source, "kind": kind, "detail": detail.into() }));
    }
    pub fn drain(&self) -> Vec<Value> {
        lk(&self.q).drain(..).collect()
    }
}

static FWD_BY_US: AtomicBool = AtomicBool::new(false);

fn ensure_forwarding() -> Result<()> {
    #[cfg(not(target_os = "qnx"))]
    let on = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").map_or(false, |s| s.trim() == "1");
    #[cfg(target_os = "qnx")]
    let on = crate::qnx::net::ipv4_forwarding_enabled();
    if on {
        return Ok(());
    }
    set_ipv4_forwarding(true)?;
    FWD_BY_US.store(true, Ordering::SeqCst);
    Ok(())
}

#[cfg(not(target_os = "qnx"))]
fn ip_cmd(args: &[&str]) -> Result<()> {
    let out = std::process::Command::new("ip").args(args).output().context("could not run ip")?;
    if out.status.success() {
        Ok(())
    } else {
        bail!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())
    }
}

#[cfg(target_os = "qnx")]
use crate::qnx::net::ip_cmd;

fn install_route(c: Cidr, via: &str, dev: &str) -> Result<()> {
    if let Some(local) = netinfo::local_conflict(c) {
        bail!("refusing {c}: overlaps directly attached network {local}");
    }
    ip_cmd(&["route", "add", &c.to_string(), "via", via, "dev", dev])
}

fn remove_route(c: Cidr, via: &str, dev: &str) {
    let _ = ip_cmd(&["route", "del", &c.to_string(), "via", via, "dev", dev]);
}

fn sync_routes(want: &[Cidr], installed: &mut Vec<Cidr>, gw: &str, dev: &str) -> (Vec<String>, Vec<String>) {
    let (mut notes, mut errs) = (Vec::new(), Vec::new());
    for c in installed.clone() {
        if !want.contains(&c) {
            remove_route(c, gw, dev);
            installed.retain(|x| *x != c);
            notes.push(format!("-{c}"));
        }
    }
    let missing: Vec<Cidr> = want.iter().copied().filter(|c| !installed.contains(c)).collect();
    if !missing.is_empty() {
        if let Err(e) = ensure_forwarding() {
            errs.push(format!("ip_forward: {e:#}"));
        }
    }
    for c in missing {
        match install_route(c, gw, dev) {
            Ok(()) => {
                installed.push(c);
                notes.push(format!("+{c}"));
            }
            Err(e) => errs.push(format!("{c}: {e:#}")),
        }
    }
    installed.sort();
    (notes, errs)
}

fn report_routes(ev: &Events, label: &str, gw: &str, dev: &str, notes: &[String], errs: &[String]) {
    if !notes.is_empty() {
        log_message(&format!("[+] {label}: routes via {gw} dev {dev}: {}", notes.join(" ")));
        ev.push(label, "routes", notes.join(" "));
    }
    for e in errs {
        log_message(&format!("[-] {label}: route error: {e}"));
        ev.push(label, "route_error", e.clone());
    }
}

fn client_routes_tick(
    ctl: &ClientCtl,
    info: &Mutex<ClientInfo>,
    ev: &Events,
    label: &str,
    dev: &str,
    gw: &str,
    installed: &mut Vec<Cidr>,
    applied: &mut u64,
) {
    let g = ctl.routes_gen.load(Ordering::SeqCst);
    if *applied == g {
        return;
    }
    *applied = g;
    let want = lk(&ctl.routes).clone();
    let (notes, errs) = sync_routes(&want, installed, gw, dev);
    report_routes(ev, label, gw, dev, &notes, &errs);
    let mut i = lk(info);
    i.routes_installed = installed.clone();
    i.route_errors = errs;
}

struct SessRoutes {
    token: Arc<AtomicBool>,
    key: Option<Vec<u8>>,
    installed: Vec<Cidr>,
    errors: Vec<String>,
}

fn read_session_key(key_id: &str, dir: &Path) -> Option<Vec<u8>> {
    let ok = |b: Vec<u8>| (b.len() == ML_DSA_87_PUB_SIZE).then_some(b);
    fs::read(key_id).ok().and_then(ok).or_else(|| {
        Path::new(key_id).file_name().and_then(|n| fs::read(dir.join(n)).ok()).and_then(ok)
    })
}

fn server_routes_tick(ctl: &ServerCtl, srv_id: u8, dir: &Path, ev: &Events, label: &str) {
    struct Snap {
        net_id: u8,
        iface: String,
        key_id: String,
        token: Arc<AtomicBool>,
    }
    let snaps: Vec<Snap> = lk(&ctl.sessions)
        .values()
        .map(|s| Snap { net_id: s.net_id, iface: s.iface.clone(), key_id: s.key_id.clone(), token: s.link.shutdown.clone() })
        .collect();
    let desired = lk(&ctl.routes).clone();
    let mut st = lk(&ctl.route_state);
    st.retain(|n, _| snaps.iter().any(|s| s.net_id == *n));
    for s in snaps {
        let fresh = || SessRoutes { token: s.token.clone(), key: None, installed: vec![], errors: vec![] };
        let ent = st.entry(s.net_id).or_insert_with(fresh);
        if !Arc::ptr_eq(&ent.token, &s.token) {
            *ent = fresh();
        }
        if ent.key.is_none() {
            ent.key = read_session_key(&s.key_id, dir);
        }
        let want: Vec<Cidr> = match &ent.key {
            Some(k) => desired.iter().filter(|(dk, _)| dk == k).flat_map(|(_, v)| v.iter().copied()).collect(),
            None => Vec::new(),
        };
        let gw = format!("10.{srv_id}.{}.2", s.net_id);
        let (notes, mut errs) = sync_routes(&want, &mut ent.installed, &gw, &s.iface);
        if ent.key.is_none() && !desired.is_empty() {
            errs.push("could not read this session's approved-key file to match it to routes".into());
        }
        report_routes(ev, label, &gw, &s.iface, &notes, &errs);
        ent.errors = errs;
    }
}

fn nap(stop: &AtomicBool, restart: Option<&AtomicBool>, total: Duration) -> bool {
    let end = Instant::now() + total;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        if restart.map_or(false, |r| r.swap(false, Ordering::SeqCst)) {
            return true;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        thread::sleep((end - now).min(Duration::from_millis(200)));
    }
}

fn jitter(max_ms: u64) -> Duration {
    Duration::from_millis(rand::rng().random_range(0..max_ms))
}

fn client_label(c: &Client) -> String {
    format!("client-{}:{}", c.peer, c.key_port)
}
fn server_label(id: u8) -> String {
    format!("server-{id}")
}

fn join_with_timeout(label: &str, h: JoinHandle<()>, limit: Duration) {
    let start = Instant::now();
    while !h.is_finished() {
        if start.elapsed() >= limit {
            log_message(&format!(
                "[!] {label}: thread did not stop within {}s (blocked in network I/O); detaching",
                limit.as_secs()
            ));
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = h.join();
}

struct ClientCtl {
    stop: AtomicBool,
    restart: AtomicBool,
    rekey_keys: Mutex<Option<Arc<KeyState>>>,
    routes: Mutex<Vec<Cidr>>,
    routes_gen: AtomicU64,
}

#[derive(Default)]
struct ClientInfo {
    phase: &'static str,
    since: Option<Instant>,
    iface: Option<String>,
    tunnel_ip: Option<String>,
    server_tunnel_ip: Option<String>,
    net_id: Option<u8>,
    data_port: Option<u16>,
    established_at: Option<Instant>,
    attempts: u64,
    kex_failures: u64,
    reconnects: u64,
    rekeys: u64,
    last_rekey: Option<Instant>,
    last_error: Option<String>,
    routes_installed: Vec<Cidr>,
    route_errors: Vec<String>,
}

fn set_phase(info: &Mutex<ClientInfo>, ev: &Events, label: &str, phase: &'static str, detail: &str) {
    let mut i = lk(info);
    if i.phase != phase {
        i.phase = phase;
        i.since = Some(Instant::now());
        if phase != "established" {
            i.established_at = None;
        }
        ev.push(label, phase, detail);
    }
}

fn set_error(info: &Mutex<ClientInfo>, e: impl Into<String>) {
    lk(info).last_error = Some(e.into());
}

enum Outcome {
    Stopped,
    Restart,
    NoTun,
    KexFailed(String),
    SetupFailed(String),
    Lost { lived: Duration },
}

fn prepare_full_tunnel(peer: &str) -> Result<()> {
    set_ipv4_forwarding(false).context("Refusing to start full tunnel without disabling IPv4 forwarding")?;
    pin_host_route(peer)?;
    arm_kill_switch().context("Could not arm kill switch during standby")?;
    Ok(())
}

fn client_main(cfg: Arc<Config>, c: Client, ctl: Arc<ClientCtl>, info: Arc<Mutex<ClientInfo>>, ev: Events) {
    let label = client_label(&c);
    let mut kex_backoff = KEX_FAIL_BACKOFF_START;
    let mut re_backoff = RECONNECT_BACKOFF_MIN_SECS;
    set_phase(&info, &ev, &label, "starting", "thread started");

    if c.full_tunnel {
        set_phase(&info, &ev, &label, "routing", "arming kill switch and pinning server route");
        loop {
            match prepare_full_tunnel(&c.peer) {
                Ok(()) => {
                    log_message(&format!("[*] {label}: full-tunnel standby (kill switch armed, forwarding off)"));
                    break;
                }
                Err(e) => {
                    set_error(&info, format!("full-tunnel prepare: {e:#}"));
                    log_message(&format!("[-] {label}: full-tunnel prepare failed ({e:#}); retrying in 5s"));
                    if !nap(&ctl.stop, None, Duration::from_secs(5)) {
                        set_phase(&info, &ev, &label, "stopped", "");
                        return;
                    }
                }
            }
        }
    }

    while !ctl.stop.load(Ordering::SeqCst) {
        lk(&info).attempts += 1;
        match client_attempt(&cfg, &c, &ctl, &info, &ev, &label) {
            Outcome::Stopped => break,
            Outcome::Restart => {
                kex_backoff = KEX_FAIL_BACKOFF_START;
                re_backoff = RECONNECT_BACKOFF_MIN_SECS;
                log_message(&format!("[*] {label}: restart requested by controller"));
            }
            Outcome::NoTun => {
                set_error(&info, "no free tun device (are you root?)");
                log_message(&format!("[-] {label}: Device Starvation: Interface allocation limits exceeded. Retrying..."));
                set_phase(&info, &ev, &label, "backoff", "no free tun device");
                if !nap(&ctl.stop, Some(&ctl.restart), Duration::from_secs(5)) {
                    break;
                }
            }
            Outcome::KexFailed(e) => {
                lk(&info).kex_failures += 1;
                set_error(&info, format!("KEX: {e}"));
                let wait = Duration::from_secs(kex_backoff) + jitter(2000);
                log_message(&format!("[-] KEX Failed for {}: {e}. Retrying in {}s...", c.peer, wait.as_secs()));
                set_phase(&info, &ev, &label, "backoff", &format!("KEX failed: {e}"));
                if !nap(&ctl.stop, Some(&ctl.restart), wait) {
                    break;
                }
                kex_backoff = (kex_backoff * 2).min(KEX_FAIL_BACKOFF_MAX);
            }
            Outcome::SetupFailed(e) => {
                kex_backoff = KEX_FAIL_BACKOFF_START;
                set_error(&info, e.clone());
                let wait = Duration::from_secs(re_backoff) + jitter(1000);
                log_message(&format!("[*] {label}: {e}; reconnecting in {}s...", wait.as_secs()));
                set_phase(&info, &ev, &label, "backoff", &e);
                if !nap(&ctl.stop, Some(&ctl.restart), wait) {
                    break;
                }
                re_backoff = (re_backoff * 2).min(RECONNECT_BACKOFF_MAX_SECS);
            }
            Outcome::Lost { lived } => {
                kex_backoff = KEX_FAIL_BACKOFF_START;
                lk(&info).reconnects += 1;
                if lived >= Duration::from_secs(RECONNECT_STABLE_SECS) {
                    re_backoff = RECONNECT_BACKOFF_MIN_SECS;
                }
                let wait = Duration::from_secs(re_backoff) + jitter(1000);
                log_message(&format!("[*] {label}: reconnecting in {}s...", wait.as_secs()));
                set_phase(&info, &ev, &label, "backoff", &format!("link lost after {}s", lived.as_secs()));
                if !nap(&ctl.stop, Some(&ctl.restart), wait) {
                    break;
                }
                re_backoff = (re_backoff * 2).min(RECONNECT_BACKOFF_MAX_SECS);
            }
        }
    }
    set_phase(&info, &ev, &label, "stopped", "");
}

fn client_attempt(
    cfg: &Config,
    c: &Client,
    ctl: &Arc<ClientCtl>,
    info: &Arc<Mutex<ClientInfo>>,
    ev: &Events,
    label: &str,
) -> Outcome {
    let key_path = cfg.client_priv();
    let cert = match fs::read(&key_path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => return Outcome::KexFailed(format!("client key {}: {e}", key_path.display())),
    };
    let srv_pub: Vec<u8> = match &c.server_pubkey {
        Some(raw) => raw.clone(),
        None => {
            let p = cfg.server_pub(&c.peer, c.key_port);
            match fs::read(&p) {
                Ok(b) => b,
                Err(e) => return Outcome::KexFailed(format!("server pubkey {}: {e}", p.display())),
            }
        }
    };

    let data_port: u16 = c.data_port.unwrap_or_else(|| rand::rng().random_range(1024..=65535));
    let mtu_size: u16 = c.mtu;
    let bucket_size: u16 = if c.cover { mtu_size + 11 } else { 0 };

    let (tun_fd, iface_name) = match allocate_tun(mtu_size) {
        Some(t) => t,
        None => return Outcome::NoTun,
    };
    {
        let mut i = lk(info);
        i.iface = Some(iface_name.clone());
        i.data_port = Some(data_port);
    }
    set_phase(info, ev, label, "handshaking", &format!("KEX -> {}:{}", c.peer, c.key_port));
    log_message(&format!("[*] Connecting KEX -> {}:{}", c.peer, c.key_port));

    let mut res = match ml_kem_client(&c.peer, c.key_port, data_port, mtu_size, &cert, &srv_pub, c.cover, 0) {
        Ok(r) => r,
        Err(e) => {
            unsafe { libc::close(tun_fd); }
            #[cfg(target_os = "qnx")]
            crate::qnx::net::destroy_interface(&iface_name);
            return Outcome::KexFailed(format!("{e}"));
        }
    };
    if ctl.stop.load(Ordering::SeqCst) {
        res.data_key.zeroize();
        unsafe { libc::close(tun_fd); }
        #[cfg(target_os = "qnx")]
        crate::qnx::net::destroy_interface(&iface_name);
        return Outcome::Stopped;
    }

    let tunnel_ip_addr = format!("10.{}.{}.2", res.svr_id, res.net_id);
    let peer_tunnel_ip = format!("10.{}.{}.1", res.svr_id, res.net_id);
    {
        let mut i = lk(info);
        i.tunnel_ip = Some(tunnel_ip_addr.clone());
        i.server_tunnel_ip = Some(peer_tunnel_ip.clone());
        i.net_id = Some(res.net_id);
    }
    if let Err(e) = configure_interface(&iface_name, &tunnel_ip_addr, &peer_tunnel_ip) {
        log_message(&format!("[-] Tunnel interface config rejected: {}", e));
        res.data_key.zeroize();
        unsafe { libc::close(tun_fd); }
        #[cfg(not(target_os = "qnx"))]
        let _ = std::process::Command::new("ip").args(["link", "delete", "dev", &iface_name]).status();
        #[cfg(target_os = "qnx")]
        crate::qnx::net::destroy_interface(&iface_name);
        return Outcome::SetupFailed(format!("interface configuration: {e}"));
    }

    if !nap(&ctl.stop, None, LINK_SETTLE) {
        res.data_key.zeroize();
        unsafe { libc::close(tun_fd); }
        #[cfg(target_os = "qnx")]
        crate::qnx::net::destroy_interface(&iface_name);
        return Outcome::Stopped;
    }

    let keys = Arc::new(KeyState::new(*res.data_key));
    res.data_key.zeroize();
    let (rekey_tx, rekey_rx) = bounded::<()>(1);
    let rekey_stop = Arc::new(AtomicBool::new(false));

    {
        let rot_keys = keys.clone();
        let rot_stop = rekey_stop.clone();
        let rot_peer_ip = peer_tunnel_ip.clone();
        let rot_cert = cert.clone();
        let rot_srv_pub = srv_pub.clone();
        let rot_info = info.clone();
        let (key_port, cover) = (c.key_port, c.cover);
        thread::spawn(move || {
            while rekey_rx.recv().is_ok() {
                if rot_stop.load(Ordering::SeqCst) {
                    break;
                }
                log_message("[*] Rekey trigger received, initiating OOB key exchange...");
                match ml_kem_client(&rot_peer_ip, key_port, data_port, mtu_size, &rot_cert, &rot_srv_pub, cover, 1) {
                    Ok(mut new_res) => {
                        if rot_stop.load(Ordering::SeqCst) {
                            new_res.data_key.zeroize();
                            log_message(
                                "[!] Rekey completed after link teardown; discarding rotation \
                                 (server may have rotated -- next connect uses init_rekey=0)",
                            );
                            break;
                        }
                        rot_keys.rotate(*new_res.data_key, true);
                        new_res.data_key.zeroize();
                        rot_keys.end_rekey(true);
                        {
                            let mut i = lk(&rot_info);
                            i.rekeys += 1;
                            i.last_rekey = Some(Instant::now());
                        }
                        log_message("[+] Session key securely rotated");
                    }
                    Err(e) => {
                        log_message(&format!("[-] Client rekey exchange failed: {}", e));
                        rot_keys.end_rekey(false);
                    }
                }
            }
        });
    }

    let started = Instant::now();
    let ctl_keys = keys.clone();
    let link = match handle_connection(
        tun_fd, keys, data_port, c.peer.clone(), true, Some(rekey_tx), peer_tunnel_ip.clone(), bucket_size,
    ) {
        Ok(l) => l,
        Err(e) => {
            log_message(&format!("[-] Worker dispatch error: {}. Reconnecting...", e));
            if c.full_tunnel {
                let _ = set_ipv4_forwarding(false);
            }
            rekey_stop.store(true, Ordering::SeqCst);
            unsafe { libc::close(tun_fd); }
            #[cfg(not(target_os = "qnx"))]
            let _ = std::process::Command::new("ip").args(["link", "delete", "dev", &iface_name]).status();
            #[cfg(target_os = "qnx")]
            crate::qnx::net::destroy_interface(&iface_name);
            return Outcome::SetupFailed(format!("link setup: {e}"));
        }
    };

    let fail = |link, why: String| {
        if c.full_tunnel {
            let _ = set_ipv4_forwarding(false);
        }
        rekey_stop.store(true, Ordering::SeqCst);
        teardown_link(link, tun_fd, Some(&iface_name));
        Outcome::SetupFailed(why)
    };

    if link.shutdown.load(Ordering::SeqCst) || link.disconnect_recv.try_recv().is_ok() {
        log_message("[!] Data plane ended during establishment; leaving kill switch armed");
        return fail(link, "data plane ended during establishment".into());
    }

    if c.full_tunnel {
        let r = (|| -> Result<()> {
            arm_kill_switch().context("Could not arm full-tunnel kill switch after tunnel establishment")?;
            set_default_via_tunnel(&iface_name, &peer_tunnel_ip)
                .context("Could not route default traffic through established tunnel")?;
            set_ipv4_forwarding(true).context("Could not enable IPv4 forwarding for established full tunnel")?;
            Ok(())
        })();
        if let Err(e) = r {
            log_message(&format!(
                "[-] Full-tunnel activation failed after link establishment: {e:#}. Tearing routing state down."
            ));
            return fail(link, format!("full-tunnel activation: {e:#}"));
        }
        log_message("[+] Full-tunnel mode active: kill switch armed and IPv4 forwarding enabled");
    }

    let (mut routes_installed, mut routes_applied): (Vec<Cidr>, u64) = (Vec::new(), u64::MAX);
    client_routes_tick(ctl, info, ev, label, &iface_name, &peer_tunnel_ip, &mut routes_installed, &mut routes_applied);

    *lk(&ctl.rekey_keys) = Some(ctl_keys);
    {
        let mut i = lk(info);
        i.established_at = Some(Instant::now());
        i.last_error = None;
    }
    set_phase(info, ev, label, "established", &format!("{tunnel_ip_addr} via {iface_name}"));

    let end = loop {
        match link.disconnect_recv.recv_timeout(Duration::from_secs(1)) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break Outcome::Lost { lived: started.elapsed() },
            Err(RecvTimeoutError::Timeout) => {
                if ctl.stop.load(Ordering::SeqCst) {
                    break Outcome::Stopped;
                }
                client_routes_tick(ctl, info, ev, label, &iface_name, &peer_tunnel_ip, &mut routes_installed, &mut routes_applied);
                if ctl.restart.swap(false, Ordering::SeqCst) {
                    break Outcome::Restart;
                }
            }
        }
    };

    *lk(&ctl.rekey_keys) = None;
    rekey_stop.store(true, Ordering::SeqCst);
    if matches!(end, Outcome::Lost { .. }) {
        log_message(&format!("[!] Connection terminated for peer {}. Reconnecting...", c.peer));
        if c.full_tunnel {
            if let Err(e) = set_ipv4_forwarding(false) {
                log_message(&format!("[-] Failed to disable IPv4 forwarding during outage cleanup: {}", e));
            }
            log_message("[!] Full-tunnel outage: kill switch remains armed and IPv4 forwarding disabled");
        }
    } else if c.full_tunnel {
        let _ = set_ipv4_forwarding(false);
    }
    teardown_link(link, tun_fd, Some(&iface_name));
    {
        let mut i = lk(info);
        i.iface = None;
        i.tunnel_ip = None;
        i.server_tunnel_ip = None;
        i.net_id = None;
        i.routes_installed.clear();
        i.route_errors.clear();
    }
    end
}

struct ClientEntry {
    spec: Client,
    ctl: Arc<ClientCtl>,
    info: Arc<Mutex<ClientInfo>>,
    join: Option<JoinHandle<()>>,
}

impl ClientEntry {
    fn spawn(cfg: &Arc<Config>, spec: Client, ev: &Events) -> Result<Self> {
        let ctl = Arc::new(ClientCtl {
            stop: AtomicBool::new(false),
            restart: AtomicBool::new(false),
            rekey_keys: Mutex::new(None),
            routes: Mutex::new(spec.routes.clone()),
            routes_gen: AtomicU64::new(0),
        });
        let info = Arc::new(Mutex::new(ClientInfo { phase: "starting", since: Some(Instant::now()), ..Default::default() }));
        let (cfg2, spec2, ctl2, info2, ev2) = (cfg.clone(), spec.clone(), ctl.clone(), info.clone(), ev.clone());
        let join = thread::Builder::new()
            .name(client_label(&spec))
            .spawn(move || client_main(cfg2, spec2, ctl2, info2, ev2))
            .context("could not spawn client thread")?;
        Ok(ClientEntry { spec, ctl, info, join: Some(join) })
    }

    fn describe(&self) -> Value {
        let i = lk(&self.info);
        let stats = i.iface.as_deref().map(iface_stats);
        json!({
            "id": client_label(&self.spec),
            "kind": "client",
            "peer": self.spec.peer, "key_port": self.spec.key_port,
            "mtu": self.spec.mtu, "cover": self.spec.cover, "full_tunnel": self.spec.full_tunnel,
            "phase": i.phase, "phase_secs": secs(i.since),
            "running": i.phase == "established",
            "uptime_secs": secs(i.established_at),
            "iface": i.iface, "tunnel_ip": i.tunnel_ip, "server_tunnel_ip": i.server_tunnel_ip,
            "net_id": i.net_id, "data_port": i.data_port,
            "attempts": i.attempts, "kex_failures": i.kex_failures, "reconnects": i.reconnects,
            "rekeys": i.rekeys, "last_rekey_secs_ago": secs(i.last_rekey),
            "last_error": i.last_error,
            "routes": {
                "configured": self.spec.routes.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
                "installed": i.routes_installed.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
                "errors": i.route_errors,
            },
            "traffic": stats,
        })
    }
}

struct ServerCtl {
    stop: AtomicBool,
    sessions: SessionMap,
    pending: PendingSet,
    kex_ok: AtomicU64,
    kex_rejected: AtomicU64,
    kex_fault: AtomicU64,
    kex_refused: AtomicU64,
    routes: Mutex<Vec<(Vec<u8>, Vec<Cidr>)>>,
    routes_gen: AtomicU64,
    route_state: Mutex<HashMap<u8, SessRoutes>>,
}

#[derive(Default)]
struct ServerInfo {
    phase: &'static str,
    since: Option<Instant>,
    last_error: Option<String>,
    identities_loaded: Option<usize>,
}

fn set_srv_phase(info: &Mutex<ServerInfo>, ev: &Events, label: &str, phase: &'static str, detail: &str) {
    let mut i = lk(info);
    if i.phase != phase {
        i.phase = phase;
        i.since = Some(Instant::now());
        ev.push(label, phase, detail);
    }
}

fn evict(ctl: &ServerCtl, net_id: u8) -> bool {
    let s = lk(&ctl.sessions).remove(&net_id);
    match s {
        Some(s) => {
            thread::spawn(move || teardown_session(s));
            true
        }
        None => false,
    }
}

fn spawn_monitor(
    net_id: u8,
    sessions: SessionMap,
    token: Arc<AtomicBool>,
    disconnect_recv: Receiver<()>,
    ev: Events,
    label: String,
) {
    thread::spawn(move || {
        let _ = disconnect_recv.recv();
        let reclaimed = {
            let mut map = lk(&sessions);
            match map.get(&net_id) {
                Some(s) if Arc::ptr_eq(&s.link.shutdown, &token) => map.remove(&net_id),
                _ => None,
            }
        };
        if let Some(sess) = reclaimed {
            log_message(&format!("[!] Session for net_id {} lost heartbeat; reclaiming tunnel resources", net_id));
            ev.push(&label, "session_lost", format!("net_id {net_id} lost heartbeat"));
            teardown_session(sess);
        }
    });
}

fn server_main(cfg: Arc<Config>, s: Server, ctl: Arc<ServerCtl>, info: Arc<Mutex<ServerInfo>>, ev: Events) {
    let label = server_label(s.id);
    let srv_id = s.id;
    let key_port = s.key_port;
    let priv_path = cfg.server_priv(srv_id);
    let keys_dir = s.keys_dir.display().to_string();
    set_srv_phase(&info, &ev, &label, "starting", "thread started");

    let srv_priv = loop {
        match fs::read(&priv_path) {
            Ok(b) => break Arc::new(Zeroizing::new(b)),
            Err(e) => {
                lk(&info).last_error = Some(format!("server private key {}: {e}", priv_path.display()));
                if !nap(&ctl.stop, None, Duration::from_secs(5)) {
                    set_srv_phase(&info, &ev, &label, "stopped", "");
                    return;
                }
            }
        }
    };
    let lease_path = cfg.lease_path(srv_id).display().to_string();
    let leases = Arc::new(Mutex::new(LeaseStore::load(&lease_path)));
    log_message(&format!("[*] Loaded identity lease store: {}", lease_path));

    let listener = loop {
        match TcpListener::bind(("0.0.0.0", key_port)) {
            Ok(l) => break l,
            Err(e) => {
                lk(&info).last_error = Some(format!("bind 0.0.0.0:{key_port}: {e}"));
                set_srv_phase(&info, &ev, &label, "bind_failed", &format!("{e}"));
                if !nap(&ctl.stop, None, Duration::from_secs(3)) {
                    set_srv_phase(&info, &ev, &label, "stopped", "");
                    return;
                }
            }
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        lk(&info).last_error = Some(format!("listener set_nonblocking: {e}"));
        set_srv_phase(&info, &ev, &label, "stopped", "listener setup failed");
        return;
    }
    lk(&info).last_error = None;
    log_message(&format!("[*] Server polling KEX on port {} with Server ID {}...", key_port, srv_id));
    set_srv_phase(&info, &ev, &label, "listening", &format!("port {key_port}"));

    let (kex_tx, kex_rx) = bounded::<ServerKexResult>(64);
    let acceptor = {
        let acc_priv = srv_priv.clone();
        let acc_leases = leases.clone();
        let acc_dir = keys_dir.clone();
        let acc_ctl = ctl.clone();
        let acc_info = info.clone();
        let inflight = Arc::new(AtomicUsize::new(0));
        let inflight_by_ip: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::new(Mutex::new(HashMap::new()));
        thread::Builder::new().name(format!("{label}-accept")).spawn(move || {
            let mut approved: Arc<Vec<ApprovedKey>> = Arc::new(load_approved_keys(&acc_dir));
            let mut loaded_at = Instant::now();
            lk(&acc_info).identities_loaded = Some(approved.len());
            log_message(&format!("[*] {} approved client identities loaded", approved.len()));
            let mut accept_backoff_ms: u64 = 50;
            while !acc_ctl.stop.load(Ordering::SeqCst) {
                let (conn, addr) = match listener.accept() {
                    Ok(c) => { accept_backoff_ms = 50; c }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    Err(e) => {
                        log_message(&format!("[-] KEX accept fault: {}", e));
                        thread::sleep(Duration::from_millis(accept_backoff_ms));
                        accept_backoff_ms = (accept_backoff_ms * 2).min(5000);
                        continue;
                    }
                };
                let _ = conn.set_nonblocking(false);
                if loaded_at.elapsed() >= APPROVED_KEYS_REFRESH {
                    approved = Arc::new(load_approved_keys(&acc_dir));
                    loaded_at = Instant::now();
                    lk(&acc_info).identities_loaded = Some(approved.len());
                }
                let ip = addr.ip();
                let slot = match KexSlot::acquire(&inflight, &inflight_by_ip, ip) {
                    Some(s) => s,
                    None => {
                        acc_ctl.kex_refused.fetch_add(1, Ordering::Relaxed);
                        log_message(&format!("[-] KEX from {} refused: handshake slot cap reached", addr));
                        drop(conn);
                        continue;
                    }
                };
                let peer_ip = ip.to_string();
                let h_priv = acc_priv.clone();
                let h_leases = acc_leases.clone();
                let h_approved = approved.clone();
                let h_tx = kex_tx.clone();
                let h_ctl = acc_ctl.clone();
                let spawned = thread::Builder::new().name("qnyx-kex".into()).spawn(move || {
                    let _slot = slot;
                    match ml_kem_server(conn, peer_ip.clone(), srv_id, &h_approved, &h_priv, &h_leases) {
                        Ok(Some(res)) => {
                            h_ctl.kex_ok.fetch_add(1, Ordering::Relaxed);
                            let _ = h_tx.send(res);
                        }
                        Ok(None) => {
                            h_ctl.kex_rejected.fetch_add(1, Ordering::Relaxed);
                            log_message(&format!(
                                "[-] Drop: untrusted peer authorization handshake rejection ({})", peer_ip));
                        }
                        Err(e) => {
                            h_ctl.kex_fault.fetch_add(1, Ordering::Relaxed);
                            log_message(&format!("[-] KEX fault from {}: {}", peer_ip, e));
                        }
                    }
                });
                if spawned.is_err() {
                    log_message("[-] Could not spawn KEX handshake thread");
                }
            }
        })
    };
    let acceptor = match acceptor {
        Ok(h) => h,
        Err(e) => {
            lk(&info).last_error = Some(format!("could not start KEX acceptor: {e}"));
            set_srv_phase(&info, &ev, &label, "stopped", "acceptor failed");
            return;
        }
    };

    let mut establishing: HashMap<u8, (Arc<AtomicBool>, JoinHandle<()>)> = HashMap::new();
    let mut routes_applied = u64::MAX;

    while !ctl.stop.load(Ordering::SeqCst) {
        establishing.retain(|_, (_, h)| !h.is_finished());
        let g = ctl.routes_gen.load(Ordering::SeqCst);
        if g != routes_applied {
            routes_applied = g;
            server_routes_tick(&ctl, srv_id, &s.keys_dir, &ev, &label);
        }
        let mut res = match kex_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(r) => r,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => {
                lk(&info).last_error = Some("KEX acceptor thread exited".into());
                log_message("[-] KEX acceptor thread exited; server cannot continue");
                break;
            }
        };
        let net_id = res.net_id;
        let mut prior_teardown: Option<JoinHandle<()>> = None;
        enum Existing {
            Rotate(Arc<KeyState>),
            Stale(&'static str),
            Reject(&'static str),
            Absent,
        }
        let state = {
            let map = lk(&ctl.sessions);
            match map.get(&net_id) {
                Some(s) if s.link.shutdown.load(Ordering::SeqCst) && res.init_rekey == 0 => {
                    Existing::Stale("previous session had already shut down")
                }
                Some(_) if res.init_rekey == 0 => Existing::Stale("client declared a fresh connect (init_rekey=0)"),
                Some(s) if s.link.shutdown.load(Ordering::SeqCst) => {
                    Existing::Reject("rekey for a session that already shut down")
                }
                Some(s) if s.data_port == res.data_port && (s.peer == res.peer || s.kex_peer == res.peer) => {
                    Existing::Rotate(s.keys.clone())
                }
                Some(_) => Existing::Reject("rekey claimed but transport tuple changed"),
                None if res.init_rekey == 1 => Existing::Reject("rekey for net_id with no live session"),
                None => Existing::Absent,
            }
        };

        match state {
            Existing::Rotate(existing_keys) => {
                log_message(&format!("[+] In-band key rotation KEX authorized for net_id {}", net_id));
                ev.push(&label, "session_rekey", format!("net_id {net_id}"));
                existing_keys.rotate(*res.data_key, false);
                res.data_key.zeroize();
                continue;
            }
            Existing::Reject(why) => {
                log_message(&format!("[!] Ignoring KEX for net_id {}: {}", net_id, why));
                res.data_key.zeroize();
                continue;
            }
            Existing::Stale(why) => {
                let old = lk(&ctl.sessions).remove(&net_id);
                if let Some(old) = old {
                    log_message(&format!("[*] Replacing session for net_id {}: {}", net_id, why));
                    prior_teardown = Some(thread::spawn(move || teardown_session(old)));
                }
            }
            Existing::Absent => {}
        }
        let mut prior_est: Option<JoinHandle<()>> = None;
        if let Some((flag, h)) = establishing.remove(&net_id) {
            if !h.is_finished() {
                log_message(&format!(
                    "[*] net_id {} re-KEXed while still establishing; superseding the stale attempt", net_id));
                flag.store(true, Ordering::SeqCst);
                prior_est = Some(h);
            }
        }
        lk(&ctl.pending).insert(net_id);
        let abort = Arc::new(AtomicBool::new(false));
        let abort_t = abort.clone();

        let (sessions_t, pending_t, ctl_t, ev_t, label_t) =
            (ctl.sessions.clone(), ctl.pending.clone(), ctl.clone(), ev.clone(), label.clone());
        let est_handle = thread::spawn(move || {
            if let Some(h) = prior_teardown {
                let _ = h.join();
            }
            if let Some(h) = prior_est {
                let _ = h.join();
                lk(&pending_t).insert(net_id);
            }
            let done = |pending: &PendingSet| {
                lk(pending).remove(&net_id);
            };

            let mtu_size: u16 = res.mtu_size;
            if !(600..=1410).contains(&mtu_size) {
                log_message("[-] Negotiated MTU outside offload range 600-1410");
                res.data_key.zeroize();
                done(&pending_t);
                return;
            }
            let bucket_size: u16 = if res.bucket_active { mtu_size + 11 } else { 0 };

            let (tun_fd, iface_name) = match allocate_tun(mtu_size) {
                Some(t) => t,
                None => {
                    log_message("[-] Device Starvation: Interface allocation limits exceeded. (Are you root?)");
                    res.data_key.zeroize();
                    done(&pending_t);
                    return;
                }
            };

            let tunnel_ip_addr = format!("10.{}.{}.1", srv_id, net_id);
            let peer_tunnel_ip = format!("10.{}.{}.2", srv_id, net_id);
            let sess_peer = peer_tunnel_ip.clone();
            if let Err(e) = configure_interface(&iface_name, &tunnel_ip_addr, &peer_tunnel_ip) {
                log_message(&format!("[-] Tunnel interface config rejected: {}", e));
                res.data_key.zeroize();
                unsafe { libc::close(tun_fd); }
                #[cfg(not(target_os = "qnx"))]
                let _ = std::process::Command::new("ip").args(["link", "delete", "dev", &iface_name]).status();
                #[cfg(target_os = "qnx")]
                crate::qnx::net::destroy_interface(&iface_name);
                done(&pending_t);
                return;
            }

            let keys = Arc::new(KeyState::new(*res.data_key));
            res.data_key.zeroize();

            match handle_connection_abortable(
                tun_fd, keys.clone(), res.data_port, res.peer.clone(), false, None, peer_tunnel_ip, bucket_size,
                Some(&abort_t),
            ) {
                Ok(link) => {
                    let key_id = res.key_path.to_string();
                    log_message(&format!(
                        "[+] Identity {} assigned sticky net_id {} ({})", key_id, net_id, tunnel_ip_addr));
                    let token = link.shutdown.clone();
                    let monitor_recv = link.disconnect_recv.clone();
                    let sess = Session {
                        net_id,
                        iface: iface_name,
                        tun_fd,
                        keys,
                        data_port: res.data_port,
                        peer: sess_peer,
                        kex_peer: res.peer.clone(),
                        link,
                        since: Instant::now(),
                        key_id,
                    };
                    if ctl_t.stop.load(Ordering::SeqCst) {
                        teardown_session(sess);
                    } else {
                        lk(&sessions_t).insert(net_id, sess);
                        ctl_t.routes_gen.fetch_add(1, Ordering::SeqCst);
                        ev_t.push(&label_t, "session_up", format!("net_id {net_id} from {}", res.peer));
                        spawn_monitor(net_id, sessions_t.clone(), token, monitor_recv, ev_t.clone(), label_t.clone());
                    }
                }
                Err(e) => {
                    log_message(&format!("[-] Worker dispatch error: {}", e));
                    unsafe { libc::close(tun_fd); }
                    #[cfg(not(target_os = "qnx"))]
                    let _ = std::process::Command::new("ip").args(["link", "delete", "dev", &iface_name]).status();
                    #[cfg(target_os = "qnx")]
                    crate::qnx::net::destroy_interface(&iface_name);
                }
            }
            done(&pending_t);
        });
        establishing.insert(net_id, (abort, est_handle));
    }

    for (flag, _) in establishing.values() {
        flag.store(true, Ordering::SeqCst);
    }
    let _ = acceptor.join();
    let start = Instant::now();
    while !lk(&ctl.pending).is_empty() && start.elapsed() < Duration::from_secs(3) {
        thread::sleep(Duration::from_millis(100));
    }
    let drained: Vec<Session> = lk(&ctl.sessions).drain().map(|(_, s)| s).collect();
    let hs: Vec<_> = drained.into_iter().map(|s| thread::spawn(move || teardown_session(s))).collect();
    for h in hs {
        let _ = h.join();
    }
    set_srv_phase(&info, &ev, &label, "stopped", "");
}

struct ServerEntry {
    spec: Server,
    ctl: Arc<ServerCtl>,
    info: Arc<Mutex<ServerInfo>>,
    join: Option<JoinHandle<()>>,
}

impl ServerEntry {
    fn spawn(cfg: &Arc<Config>, spec: Server, ev: &Events) -> Result<Self> {
        let ctl = Arc::new(ServerCtl {
            stop: AtomicBool::new(false),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending: Arc::new(Mutex::new(HashSet::new())),
            kex_ok: AtomicU64::new(0),
            kex_rejected: AtomicU64::new(0),
            kex_fault: AtomicU64::new(0),
            kex_refused: AtomicU64::new(0),
            routes: Mutex::new(spec.routes.clone()),
            routes_gen: AtomicU64::new(0),
            route_state: Mutex::new(HashMap::new()),
        });
        let info = Arc::new(Mutex::new(ServerInfo { phase: "starting", since: Some(Instant::now()), ..Default::default() }));
        let (cfg2, spec2, ctl2, info2, ev2) = (cfg.clone(), spec.clone(), ctl.clone(), info.clone(), ev.clone());
        let join = thread::Builder::new()
            .name(server_label(spec.id))
            .spawn(move || server_main(cfg2, spec2, ctl2, info2, ev2))
            .context("could not spawn server thread")?;
        Ok(ServerEntry { spec, ctl, info, join: Some(join) })
    }

    fn describe(&self) -> Value {
        let i = lk(&self.info);
        let sessions: Vec<Value> = {
            let map = lk(&self.ctl.sessions);
            let rs_map = lk(&self.ctl.route_state);
            let mut v: Vec<&Session> = map.values().collect();
            v.sort_by_key(|s| s.net_id);
            v.into_iter()
                .map(|s| {
                    let rs = rs_map.get(&s.net_id).filter(|r| Arc::ptr_eq(&r.token, &s.link.shutdown));
                    json!({
                        "net_id": s.net_id, "iface": s.iface,
                        "tunnel_ip": format!("10.{}.{}.2", self.spec.id, s.net_id),
                        "peer_tunnel_ip": s.peer, "kex_peer": s.kex_peer, "data_port": s.data_port,
                        "identity": s.key_id, "uptime_secs": s.since.elapsed().as_secs(),
                        "routes": {
                            "installed": rs.map(|r| r.installed.iter().map(|c| c.to_string()).collect::<Vec<_>>()).unwrap_or_default(),
                            "errors": rs.map(|r| r.errors.clone()).unwrap_or_default(),
                        },
                        "traffic": iface_stats(&s.iface),
                    })
                })
                .collect()
        };
        json!({
            "id": server_label(self.spec.id), "kind": "server",
            "server_id": self.spec.id, "key_port": self.spec.key_port,
            "approved_pubkeys_dir": self.spec.keys_dir, "approved_keys": self.spec.keys.len(),
            "identities_loaded_by_listener": i.identities_loaded,
            "phase": i.phase, "phase_secs": secs(i.since),
            "running": i.phase == "listening",
            "establishing": lk(&self.ctl.pending).len(),
            "routes_configured": self.spec.routes.iter().map(|(_, v)| v.len()).sum::<usize>(),
            "session_count": sessions.len(), "sessions": sessions,
            "kex": {
                "ok": self.ctl.kex_ok.load(Ordering::Relaxed),
                "rejected": self.ctl.kex_rejected.load(Ordering::Relaxed),
                "fault": self.ctl.kex_fault.load(Ordering::Relaxed),
                "refused_slot_cap": self.ctl.kex_refused.load(Ordering::Relaxed),
            },
            "last_error": i.last_error,
        })
    }
}

pub struct ApplyReport {
    pub changes: Vec<String>,
    pub errors: Vec<String>,
}

pub struct Manager {
    cfg: Arc<Config>,
    ev: Events,
    servers: BTreeMap<String, ServerEntry>,
    clients: BTreeMap<String, ClientEntry>,
}

impl Manager {
    pub fn new(cfg: Arc<Config>, ev: Events) -> Self {
        Manager { cfg, ev, servers: BTreeMap::new(), clients: BTreeMap::new() }
    }

    pub fn apply(&mut self, plan: &Plan) -> ApplyReport {
        let mut rep = ApplyReport { changes: vec![], errors: vec![] };
        let servers: Vec<&Server> = plan.servers.iter().filter(|s| s.enabled).collect();
        let clients: Vec<&Client> = plan.clients.iter().filter(|c| c.enabled).collect();

        for s in &servers {
            match sync_keys(&self.cfg, s) {
                Ok(r) => {
                    if r.added + r.removed > 0 {
                        rep.changes.push(format!(
                            "server {}: keys +{} -{} in {}", s.id, r.added, r.removed, s.keys_dir.display()));
                    }
                    if !r.revoked.is_empty() {
                        if let Some(e) = self.servers.get(&server_label(s.id)) {
                            let kicked = evict_revoked(&e.ctl, &r.revoked);
                            if !kicked.is_empty() {
                                rep.changes.push(format!(
                                    "server {}: evicted {} live session(s) of revoked keys (net_id {:?})",
                                    s.id, kicked.len(), kicked));
                                self.ev.push(&server_label(s.id), "revoked_evicted", format!("net_id {:?}", kicked));
                            }
                        }
                    }
                    if s.keys.is_empty() {
                        log_message(&format!("[qnyxd] server {}: approved key set is EMPTY, no client can connect", s.id));
                    }
                }
                Err(e) => rep.errors.push(format!("server {}: key sync failed: {e:#}", s.id)),
            }
        }

        let had_full = self.clients.values().any(|e| e.spec.full_tunnel);
        let want_full = clients.iter().any(|c| c.full_tunnel);

        let want_srv: BTreeMap<String, &Server> = servers.iter().map(|s| (server_label(s.id), *s)).collect();
        let want_cli: BTreeMap<String, &Client> = clients.iter().map(|c| (client_label(c), *c)).collect();

        let mut stopping: Vec<(String, JoinHandle<()>)> = Vec::new();
        let mut to_start_srv: Vec<(String, Server, &'static str)> = Vec::new();
        let mut to_start_cli: Vec<(String, Client, &'static str)> = Vec::new();

        let gone: Vec<String> = self.servers.keys().filter(|k| !want_srv.contains_key(*k)).cloned().collect();
        for k in gone {
            if let Some(mut e) = self.servers.remove(&k) {
                rep.changes.push(format!("{k}: stopped (removed)"));
                stop_server(&mut e, &k, &mut stopping);
            }
        }
        for (k, w) in &want_srv {
            let action = match self.servers.get(k) {
                Some(e) if e.spec.key_port == w.key_port && e.spec.keys_dir == w.keys_dir => 0,
                Some(_) => 1,
                None => 2,
            };
            match action {
                0 => {
                    if let Some(e) = self.servers.get_mut(k) {
                        e.spec.keys = w.keys.clone();
                        if e.spec.routes != w.routes {
                            e.spec.routes = w.routes.clone();
                            *lk(&e.ctl.routes) = w.routes.clone();
                            e.ctl.routes_gen.fetch_add(1, Ordering::SeqCst);
                            rep.changes.push(format!("{k}: routed subnets updated"));
                        }
                    }
                }
                1 => {
                    if let Some(mut e) = self.servers.remove(k) {
                        stop_server(&mut e, k, &mut stopping);
                    }
                    to_start_srv.push((k.clone(), (*w).clone(), "restarted (arguments changed)"));
                }
                _ => to_start_srv.push((k.clone(), (*w).clone(), "started")),
            }
        }

        let gone: Vec<String> = self.clients.keys().filter(|k| !want_cli.contains_key(*k)).cloned().collect();
        for k in gone {
            if let Some(mut e) = self.clients.remove(&k) {
                rep.changes.push(format!("{k}: stopped (removed)"));
                stop_client(&mut e, &k, &mut stopping);
            }
        }
        for (k, w) in &want_cli {
            let action = match self.clients.get(k) {
                Some(e) if e.spec.same_link(w) => 0,
                Some(_) => 1,
                None => 2,
            };
            match action {
                0 => {
                    if let Some(e) = self.clients.get_mut(k) {
                        if e.spec.routes != w.routes {
                            e.spec.routes = w.routes.clone();
                            *lk(&e.ctl.routes) = w.routes.clone();
                            e.ctl.routes_gen.fetch_add(1, Ordering::SeqCst);
                            rep.changes.push(format!("{k}: routed subnets updated"));
                        }
                    }
                }
                1 => {
                    if let Some(mut e) = self.clients.remove(k) {
                        stop_client(&mut e, k, &mut stopping);
                    }
                    to_start_cli.push((k.clone(), (*w).clone(), "restarted (arguments changed)"));
                }
                _ => to_start_cli.push((k.clone(), (*w).clone(), "started")),
            }
        }

        for (label, h) in stopping {
            join_with_timeout(&label, h, STOP_JOIN_TIMEOUT);
        }

        for (k, spec, how) in to_start_srv {
            match ServerEntry::spawn(&self.cfg, spec, &self.ev) {
                Ok(e) => { rep.changes.push(format!("{k}: {how}")); self.servers.insert(k, e); }
                Err(e) => rep.errors.push(format!("{k}: {e:#}")),
            }
        }
        for (k, spec, how) in to_start_cli {
            match ClientEntry::spawn(&self.cfg, spec, &self.ev) {
                Ok(e) => { rep.changes.push(format!("{k}: {how}")); self.clients.insert(k, e); }
                Err(e) => rep.errors.push(format!("{k}: {e:#}")),
            }
        }

        if had_full && !want_full {
            disarm_kill_switch();
            rep.changes.push("full tunnel removed: kill-switch blackhole routes deleted".into());
        }
        let any_routes = servers.iter().any(|s| !s.routes.is_empty()) || clients.iter().any(|c| !c.routes.is_empty());
        if want_full {
            FWD_BY_US.store(false, Ordering::SeqCst); 
        } else if !any_routes && FWD_BY_US.swap(false, Ordering::SeqCst) {
            let _ = set_ipv4_forwarding(false);
            rep.changes.push("net.ipv4.ip_forward restored to 0 (no routed subnets left)".into());
        }
        rep
    }

    pub fn command(&mut self, cmd: &Command) -> Result<String> {
        match cmd {
            Command::Status | Command::GetConfig => Ok("status refreshed".into()),
            Command::RestartClient { peer, key_port } => {
                let label = format!("client-{}:{}", peer.trim(), key_port);
                let e = self.clients.get(&label).with_context(|| format!("no running client {label}"))?;
                e.ctl.restart.store(true, Ordering::SeqCst);
                Ok(format!("{label}: restart requested"))
            }
            Command::Rekey { peer, key_port } => {
                let label = format!("client-{}:{}", peer.trim(), key_port);
                let e = self.clients.get(&label).with_context(|| format!("no running client {label}"))?;
                let keys = lk(&e.ctl.rekey_keys);
                match keys.as_ref() {
                    None => bail!("{label} is not established"),
                    Some(keys) => {
                        keys.request_rekey();
                        Ok(format!("{label}: rekey triggered"))
                    }
                }
            }
            Command::RestartServer { server_id } => {
                let label = server_label(*server_id as u8);
                let mut e = self.servers.remove(&label).with_context(|| format!("no running {label}"))?;
                let spec = e.spec.clone();
                let mut stopping = Vec::new();
                stop_server(&mut e, &label, &mut stopping);
                for (l, h) in stopping {
                    join_with_timeout(&l, h, STOP_JOIN_TIMEOUT);
                }
                let n = ServerEntry::spawn(&self.cfg, spec, &self.ev)?;
                self.servers.insert(label.clone(), n);
                Ok(format!("{label}: restarted"))
            }
            Command::Kick { server_id, net_id } => {
                let label = server_label(*server_id as u8);
                let e = self.servers.get(&label).with_context(|| format!("no running {label}"))?;
                let targets: Vec<u8> = match net_id {
                    Some(n) => vec![*n as u8],
                    None => lk(&e.ctl.sessions).keys().copied().collect(),
                };
                let mut kicked = Vec::new();
                for n in targets {
                    if evict(&e.ctl, n) {
                        kicked.push(n);
                    }
                }
                if kicked.is_empty() && net_id.is_some() {
                    bail!("{label}: no session with net_id {}", net_id.unwrap());
                }
                self.ev.push(&label, "session_kicked", format!("net_id {:?}", kicked));
                Ok(format!("{label}: kicked net_id {:?}", kicked))
            }
            Command::Exec { cmd } => run_shell(cmd),
            Command::RotateController { .. } => bail!("rotate_controller must be the only command in its document"),
        }
    }

    pub fn status(&self) -> Value {
        json!({
            "servers": self.servers.values().map(ServerEntry::describe).collect::<Vec<_>>(),
            "clients": self.clients.values().map(ClientEntry::describe).collect::<Vec<_>>(),
        })
    }

    pub fn shutdown(&mut self) {
        let mut stopping = Vec::new();
        for (k, e) in self.servers.iter_mut() {
            stop_server(e, k, &mut stopping);
        }
        for (k, e) in self.clients.iter_mut() {
            stop_client(e, k, &mut stopping);
        }
        for (l, h) in stopping {
            join_with_timeout(&l, h, STOP_JOIN_TIMEOUT);
        }
        self.servers.clear();
        self.clients.clear();
        if FWD_BY_US.swap(false, Ordering::SeqCst) {
            let _ = set_ipv4_forwarding(false);
        }
    }
}

fn cap(mut s: String, max: usize) -> String {
    if s.len() > max {
        s.truncate(max);
        while !s.is_char_boundary(s.len()) {
            s.pop();
        }
        s.push_str("\n...[truncated]");
    }
    s
}





fn run_shell(cmd: &str) -> Result<String> {
    if let Some(why) = exec_flag_problem(Path::new(EXEC_FLAG)) {
        log_message(&format!("[exec] refused ({why}): {cmd}"));
        bail!("No Exec Enabled");
    }
    log_message(&format!("[exec] running: {cmd}"));
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn /bin/sh")?;

    let mut stdout = child.stdout.take().context("no stdout pipe")?;
    let mut stderr = child.stderr.take().context("no stderr pipe")?;
    let out_rd = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_rd = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + EXEC_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_rd.join();
                    let _ = err_rd.join();
                    bail!("command timed out after {}s and was killed", EXEC_TIMEOUT.as_secs());
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => bail!("failed waiting on child: {e}"),
        }
    };

    let stdout = String::from_utf8_lossy(&out_rd.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_rd.join().unwrap_or_default()).into_owned();
    let code = status.code().map_or_else(|| "signal".to_string(), |c| c.to_string());

    let mut out = format!("$ {cmd}\nexit: {code}\n");
    out.push_str(&cap(stdout, EXEC_OUTPUT_CAP));
    if !stderr.trim().is_empty() {
        out.push_str("\n[stderr]\n");
        out.push_str(&cap(stderr, EXEC_OUTPUT_CAP));
    }
    Ok(out)
}

fn stop_server(e: &mut ServerEntry, label: &str, out: &mut Vec<(String, JoinHandle<()>)>) {
    e.ctl.stop.store(true, Ordering::SeqCst);
    if let Some(h) = e.join.take() {
        out.push((label.to_string(), h));
    }
}

fn stop_client(e: &mut ClientEntry, label: &str, out: &mut Vec<(String, JoinHandle<()>)>) {
    e.ctl.stop.store(true, Ordering::SeqCst);
    if let Some(h) = e.join.take() {
        out.push((label.to_string(), h));
    }
}

fn evict_revoked(ctl: &ServerCtl, revoked: &HashSet<String>) -> Vec<u8> {
    let ids: Vec<u8> = lk(&ctl.sessions)
        .values()
        .filter(|s| revoked.contains(&s.key_id))
        .map(|s| s.net_id)
        .collect();
    ids.into_iter().filter(|n| evict(ctl, *n)).collect()
}

struct SyncReport {
    added: usize,
    removed: usize,
    revoked: HashSet<String>,
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(name))?;
    Ok(())
}

fn sync_keys(cfg: &Config, s: &Server) -> Result<SyncReport> {
    fs::create_dir_all(&cfg.keys_root)?;
    fs::create_dir_all(&s.keys_dir)?;
    let root = fs::canonicalize(&cfg.keys_root)?;
    let dir = fs::canonicalize(&s.keys_dir)?;
    if dir == root || !dir.starts_with(&root) {
        bail!("{} resolves outside {}", s.keys_dir.display(), root.display());
    }

    let desired: HashSet<&Vec<u8>> = s.keys.iter().collect();
    let mut present: HashSet<Vec<u8>> = HashSet::new();
    let mut rep = SyncReport { added: 0, removed: 0, revoked: HashSet::new() };

    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.is_file() || meta.len() != ML_DSA_87_PUB_SIZE as u64 {
            continue;
        }
        let bytes = fs::read(entry.path())?;
        if desired.contains(&bytes) && present.insert(bytes.clone()) {
            continue;
        }
        let is_revoked = !desired.contains(&bytes);
        fs::remove_file(entry.path())?;
        rep.removed += 1;
        if is_revoked {
            rep.revoked.insert(entry.path().display().to_string());
            if let Some(name) = entry.path().file_name() {
                rep.revoked.insert(s.keys_dir.join(name).display().to_string());
            }
        }
    }

    for k in &s.keys {
        if !present.contains(k) {
            let name = format!("qnyxd-{}.pub", &hex::encode(Sha256::digest(k))[..32]);
            write_atomic(&dir, &name, k, 0o644)?;
            rep.added += 1;
        }
    }
    Ok(rep)
}
#[cfg(test)]
mod exec_flag_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn exec_needs_a_private_file_holding_exactly_one() {
        let d = std::path::PathBuf::from(format!("/tmp/qnyx-exec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let f = d.join("exec");
        assert!(exec_flag_problem(&f).is_some(), "missing file");
        for (body, ok) in [(&b"1"[..], true), (b"1\n", false), (b"0", false), (b"", false), (b"11", false), (b"yes", false)] {
            fs::write(&f, body).unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(exec_flag_problem(&f).is_none(), ok, "{body:?}");
        }
        fs::write(&f, b"1").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(exec_flag_problem(&f).is_some(), "world-writable");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(exec_flag_problem(&f).is_none());
        let l = d.join("link");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(exec_flag_problem(&l).is_some(), "symlink");
        fs::remove_file(&f).unwrap();
        fs::create_dir(&f).unwrap();
        assert!(exec_flag_problem(&f).is_some(), "directory");
        let _ = fs::remove_dir_all(&d);
    }
}
