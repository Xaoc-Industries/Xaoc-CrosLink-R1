use super::spec::{State, ML_DSA_87_PUB_SIZE};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    time::Instant,
};

pub const PROTOCOL: u32 = 2;
const MAX_LISTED_KEYS: usize = 128;

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn b64_fingerprint(s: &str) -> Option<String> {
    B64.decode(s.trim()).ok().map(|b| sha256_hex(&b))
}

fn read(p: &str) -> Option<String> {
    fs::read_to_string(p).ok()
}

fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned()).filter(|s| !s.is_empty())
}

fn os_pretty_name() -> Option<String> {
    read("/etc/os-release")?
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
}

fn meminfo_kb(key: &str) -> Option<u64> {
    read("/proc/meminfo")?.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

fn loadavg() -> Option<[f64; 3]> {
    let s = read("/proc/loadavg")?;
    let mut it = s.split_whitespace().take(3).map(|x| x.parse::<f64>().ok());
    Some([it.next()??, it.next()??, it.next()??])
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn host() -> Value {
    json!({
        "hostname": hostname(),
        "os": os_pretty_name(),
        "kernel": read("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()),
        "arch": std::env::consts::ARCH,
        "cpus": std::thread::available_parallelism().map(|n| n.get()).ok(),
        "load": loadavg(),
        "mem_total_kb": meminfo_kb("MemTotal"),
        "mem_available_kb": meminfo_kb("MemAvailable"),
        "root": is_root(),
    })
}

struct Sample {
    at: Instant,
    rx: u64,
    tx: u64,
    rx_bps: Option<u64>,
    tx_bps: Option<u64>,
}

#[derive(Default)]
pub struct Rates {
    last: HashMap<String, Sample>,
}

impl Rates {
    fn annotate(&mut self, key: &str, traffic: &mut Value, now: Instant) {
        let (Some(rx), Some(tx)) = (traffic["rx_bytes"].as_u64(), traffic["tx_bytes"].as_u64()) else {
            return;
        };
        let (rx_bps, tx_bps) = match self.last.get_mut(key) {
            Some(s) if now.duration_since(s.at).as_secs_f64() < 1.0 => (s.rx_bps, s.tx_bps),
            Some(s) => {
                let dt = now.duration_since(s.at).as_secs_f64();
                let r = Some((rx.saturating_sub(s.rx) as f64 / dt) as u64);
                let t = Some((tx.saturating_sub(s.tx) as f64 / dt) as u64);
                *s = Sample { at: now, rx, tx, rx_bps: r, tx_bps: t };
                (r, t)
            }
            None => {
                self.last.insert(key.to_string(), Sample { at: now, rx, tx, rx_bps: None, tx_bps: None });
                (None, None)
            }
        };
        traffic["rx_bps"] = json!(rx_bps);
        traffic["tx_bps"] = json!(tx_bps);
    }

    fn retain(&mut self, live: &HashSet<String>) {
        self.last.retain(|k, _| live.contains(k));
    }
}

fn session_fingerprint(key_id: &str, dir: &Path) -> Option<String> {
    let ok = |b: Vec<u8>| (b.len() == ML_DSA_87_PUB_SIZE).then_some(b);
    fs::read(key_id)
        .ok()
        .and_then(ok)
        .or_else(|| Path::new(key_id).file_name().and_then(|n| fs::read(dir.join(n)).ok()).and_then(ok))
        .map(|b| sha256_hex(&b))
}

pub fn enrich(status: &mut Value, state: &State, rates: &mut Rates) {
    let now = Instant::now();
    let mut live = HashSet::new();

    if let Some(clients) = status["clients"].as_array_mut() {
        for c in clients {
            let peer = c["peer"].as_str().unwrap_or("").to_string();
            let port = c["key_port"].as_u64().unwrap_or(0);
            let spec = state.client.iter().find(|x| x.peer.trim() == peer && u64::from(x.key_port) == port);
            c["server_pubkey_sha256"] = json!(spec.and_then(|x| x.server_pubkey.as_deref()).and_then(b64_fingerprint));
            if let Some(iface) = c["iface"].as_str().map(str::to_owned) {
                let key = format!("c:{peer}:{port}:{iface}");
                rates.annotate(&key, &mut c["traffic"], now);
                live.insert(key);
            }
        }
    }

    if let Some(servers) = status["servers"].as_array_mut() {
        for s in servers {
            let sid = s["server_id"].as_u64().unwrap_or(0);
            let dir = s["approved_pubkeys_dir"].as_str().unwrap_or("").to_string();
            let Some(sessions) = s["sessions"].as_array_mut() else { continue };
            for sess in sessions {
                let key_id = sess["identity"].as_str().unwrap_or("").to_string();
                sess["identity_sha256"] = json!(session_fingerprint(&key_id, Path::new(&dir)));
                if let Some(iface) = sess["iface"].as_str().map(str::to_owned) {
                    let key = format!("s:{sid}:{iface}");
                    rates.annotate(&key, &mut sess["traffic"], now);
                    live.insert(key);
                }
            }
        }
    }
    rates.retain(&live);
}

pub fn desired(state: &State, sha256: &str) -> Value {
    let servers: Vec<Value> = state
        .server
        .iter()
        .map(|s| {
            let fps: Vec<String> = s.approved_pubkeys.iter().filter_map(|k| b64_fingerprint(k)).collect();
            json!({
                "server_id": s.server_id,
                "key_port": s.key_port,
                "enabled": s.enabled,
                "approved_keys": s.approved_pubkeys.len(),
                "approved_sha256": fps.iter().take(MAX_LISTED_KEYS).collect::<Vec<_>>(),
                "approved_sha256_more": fps.len().saturating_sub(MAX_LISTED_KEYS),
                "routed_subnets": s.routes.iter().map(|r| r.subnets.len()).sum::<usize>(),
            })
        })
        .collect();
    let clients: Vec<Value> = state
        .client
        .iter()
        .map(|c| {
            json!({
                "peer": c.peer.trim(),
                "key_port": c.key_port,
                "enabled": c.enabled,
                "cover": c.cover,
                "full_tunnel": c.full_tunnel,
                "mtu": c.mtu,
                "data_port": c.data_port,
                "routed_subnets": c.routes.len(),
                "server_pubkey_sha256": c.server_pubkey.as_deref().and_then(b64_fingerprint),
            })
        })
        .collect();
    json!({ "sha256": sha256, "servers": servers, "clients": clients })
}

fn issue(severity: &str, scope: &str, code: &str, message: impl Into<String>) -> Value {
    json!({ "severity": severity, "scope": scope, "code": code, "message": message.into() })
}

pub fn issues(status: &Value, state: &State, skipped: u64, pinned: bool) -> Vec<Value> {
    let mut out = Vec::new();
    if !is_root() {
        out.push(issue("warn", "daemon", "not_root", "qnyxd is not running as root; tunnel devices and routes cannot be created."));
    }
    if !pinned {
        out.push(issue("info", "daemon", "controller_unpinned", "No controller is pinned yet; the first signed document (seq 0) pins one."));
    }
    if skipped > 0 {
        out.push(issue("warn", "daemon", "board_skipped", format!("{skipped} undecryptable message(s) from the controller were skipped; the channel key is renegotiated automatically.")));
    }

    let empty = Vec::new();
    let clients = status["clients"].as_array().unwrap_or(&empty);
    let servers = status["servers"].as_array().unwrap_or(&empty);

    for want in state.client.iter().filter(|c| c.enabled) {
        let running = clients.iter().any(|c| {
            c["peer"].as_str() == Some(want.peer.trim()) && c["key_port"].as_u64() == Some(u64::from(want.key_port))
        });
        if !running {
            let scope = format!("client-{}:{}", want.peer.trim(), want.key_port);
            out.push(issue("warn", &scope, "client_not_running", "Configured and enabled, but no tunnel client is running for it."));
        }
    }
    for want in state.server.iter().filter(|s| s.enabled) {
        if !servers.iter().any(|s| s["server_id"].as_u64() == Some(u64::from(want.server_id))) {
            out.push(issue("warn", &format!("server-{}", want.server_id), "server_not_running", "Configured and enabled, but no tunnel server is running for it."));
        }
    }

    for c in clients {
        let scope = c["id"].as_str().unwrap_or("client").to_string();
        let phase = c["phase"].as_str().unwrap_or("");
        let err = c["last_error"].as_str();
        match phase {
            "established" => {
                for e in c["routes"]["errors"].as_array().unwrap_or(&empty) {
                    out.push(issue("warn", &scope, "route_error", e.as_str().unwrap_or("route error")));
                }
            }
            "backoff" => out.push(issue("error", &scope, "client_down", err.unwrap_or("Connection failed; retrying with backoff."))),
            "stopped" => {}
            _ => {
                let stuck = c["phase_secs"].as_u64().unwrap_or(0) > 90;
                if stuck {
                    out.push(issue("warn", &scope, "client_stuck", format!("Still in '{phase}' after {}s.{}", c["phase_secs"], err.map_or(String::new(), |e| format!(" Last error: {e}")))));
                }
            }
        }
    }

    for s in servers {
        let scope = s["id"].as_str().unwrap_or("server").to_string();
        let phase = s["phase"].as_str().unwrap_or("");
        match phase {
            "listening" => {}
            "bind_failed" => out.push(issue("error", &scope, "bind_failed", s["last_error"].as_str().unwrap_or("Cannot bind the key port."))),
            "stopped" => {}
            _ => {
                if s["phase_secs"].as_u64().unwrap_or(0) > 60 {
                    out.push(issue("warn", &scope, "server_stuck", format!("Still in '{phase}' after {}s.", s["phase_secs"])));
                }
            }
        }
        if phase == "listening" {
            if let Some(e) = s["last_error"].as_str() {
                out.push(issue("warn", &scope, "server_error", e));
            }
        }
        for sess in s["sessions"].as_array().unwrap_or(&empty) {
            for e in sess["routes"]["errors"].as_array().unwrap_or(&empty) {
                let net = sess["net_id"].as_u64().unwrap_or(0);
                out.push(issue("warn", &format!("{scope}/net{net}"), "route_error", e.as_str().unwrap_or("route error")));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::spec::{RawClient, RawServer};

    fn key(n: u8) -> String {
        B64.encode(vec![n; ML_DSA_87_PUB_SIZE])
    }

    fn raw_client(peer: &str, port: u32, server_key: Option<String>) -> RawClient {
        RawClient {
            peer: peer.into(),
            key_port: port,
            data_port: None,
            mtu: None,
            cover: false,
            full_tunnel: false,
            server_pubkey: server_key,
            routes: vec![],
            enabled: true,
        }
    }

    #[test]
    fn fingerprint_is_sha256_of_decoded_key() {
        let fp = b64_fingerprint(&key(7)).unwrap();
        assert_eq!(fp, sha256_hex(&vec![7u8; ML_DSA_87_PUB_SIZE]));
        assert!(b64_fingerprint("!!!not base64!!!").is_none());
    }

    #[test]
    fn rates_need_two_samples_and_reuse_within_a_second() {
        let mut r = Rates::default();
        let t0 = Instant::now();
        let mut t = json!({ "rx_bytes": 1000u64, "tx_bytes": 500u64 });
        r.annotate("a", &mut t, t0);
        assert!(t["rx_bps"].is_null());
        let mut t = json!({ "rx_bytes": 1500u64, "tx_bytes": 500u64 });
        r.annotate("a", &mut t, t0 + std::time::Duration::from_millis(400));
        assert!(t["rx_bps"].is_null(), "too close to the first sample");
        let mut t = json!({ "rx_bytes": 3000u64, "tx_bytes": 1500u64 });
        r.annotate("a", &mut t, t0 + std::time::Duration::from_secs(2));
        assert_eq!(t["rx_bps"], 1000);
        assert_eq!(t["tx_bps"], 500);
        let mut t = json!({ "rx_bytes": 3500u64, "tx_bytes": 1700u64 });
        r.annotate("a", &mut t, t0 + std::time::Duration::from_millis(2300));
        assert_eq!(t["rx_bps"], 1000, "reused inside the one-second window");
        let mut t = json!({ "rx_bytes": 10u64, "tx_bytes": 10u64 });
        r.annotate("a", &mut t, t0 + std::time::Duration::from_secs(5));
        assert_eq!(t["rx_bps"], 0);
        let mut t = Value::Null;
        r.annotate("b", &mut t, t0);
        assert!(t.is_null());
    }

    #[test]
    fn enrich_adds_fingerprints_and_rates() {
        let skey = key(9);
        let state = State { server: vec![], client: vec![raw_client("192.0.2.10", 443, Some(skey.clone()))] };
        let mut st = json!({
            "clients": [{ "peer": "192.0.2.10", "key_port": 443, "iface": "qnx1", "traffic": { "rx_bytes": 10u64, "tx_bytes": 20u64 } }],
            "servers": [{ "server_id": 3, "approved_pubkeys_dir": "/nonexistent", "sessions": [
                { "net_id": 1, "iface": "qnx2", "identity": "/nonexistent/x.pub", "traffic": { "rx_bytes": 1u64, "tx_bytes": 2u64 } } ] }]
        });
        let mut rates = Rates::default();
        enrich(&mut st, &state, &mut rates);
        assert_eq!(st["clients"][0]["server_pubkey_sha256"], b64_fingerprint(&skey).unwrap());
        assert!(st["clients"][0]["traffic"]["rx_bps"].is_null());
        assert!(st["servers"][0]["sessions"][0]["identity_sha256"].is_null(), "unreadable key file");
        assert_eq!(rates.last.len(), 2);
        st["clients"] = json!([]);
        st["servers"] = json!([]);
        enrich(&mut st, &state, &mut rates);
        assert!(rates.last.is_empty(), "samples of vanished links are dropped");
    }

    #[test]
    fn session_fingerprint_reads_by_path_or_by_name_in_dir() {
        let d = std::path::PathBuf::from(format!("/tmp/qnyx-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let pk = vec![5u8; ML_DSA_87_PUB_SIZE];
        fs::write(d.join("c1.pub"), &pk).unwrap();
        let want = sha256_hex(&pk);
        assert_eq!(session_fingerprint(d.join("c1.pub").to_str().unwrap(), &d), Some(want.clone()));
        assert_eq!(session_fingerprint("/elsewhere/c1.pub", &d), Some(want));
        fs::write(d.join("short.pub"), b"abc").unwrap();
        assert_eq!(session_fingerprint("short.pub", &d), None, "wrong size is not a key");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn desired_summary_lists_fingerprints_and_hash() {
        let state = State {
            server: vec![RawServer {
                server_id: 4,
                key_port: 51824,
                approved_pubkeys_dir: "/etc/qnyx/k/s4".into(),
                approved_pubkeys: vec![key(1), key(2)],
                routes: vec![],
                enabled: true,
            }],
            client: vec![raw_client("192.0.2.10", 443, None)],
        };
        let d = desired(&state, &state.sha256());
        assert_eq!(d["sha256"], state.sha256());
        assert_eq!(d["servers"][0]["approved_keys"], 2);
        assert_eq!(d["servers"][0]["approved_sha256"][0], b64_fingerprint(&key(1)).unwrap());
        assert_eq!(d["clients"][0]["peer"], "192.0.2.10");
        assert!(d["clients"][0]["server_pubkey_sha256"].is_null());
    }

    #[test]
    fn issues_flag_what_is_wrong() {
        let state = State { server: vec![], client: vec![raw_client("192.0.2.10", 443, None), raw_client("192.0.2.11", 443, None)] };
        let st = json!({
            "clients": [
                { "id": "client-192.0.2.10:443", "peer": "192.0.2.10", "key_port": 443, "phase": "backoff", "last_error": "KEX: timed out", "routes": { "errors": [] } },
                { "id": "client-192.0.2.11:443", "peer": "192.0.2.11", "key_port": 443, "phase": "established", "routes": { "errors": ["10.0.0.0/24: refusing"] } },
            ],
            "servers": [{ "id": "server-3", "server_id": 3, "phase": "bind_failed", "last_error": "address in use", "sessions": [] }],
        });
        let list = issues(&st, &state, 2, false);
        let has = |code: &str, sev: &str| list.iter().any(|i| i["code"] == code && i["severity"] == sev);
        assert!(has("client_down", "error"));
        assert!(has("route_error", "warn"));
        assert!(has("bind_failed", "error"));
        assert!(has("board_skipped", "warn"));
        assert!(has("controller_unpinned", "info"));
        let down = list.iter().find(|i| i["code"] == "client_down").unwrap();
        assert_eq!(down["message"], "KEX: timed out");
        assert_eq!(down["scope"], "client-192.0.2.10:443");

        let list = issues(&json!({ "clients": [], "servers": [] }), &state, 0, true);
        assert_eq!(list.iter().filter(|i| i["code"] == "client_not_running").count(), 2);
        assert!(!list.iter().any(|i| i["code"] == "controller_unpinned"));
    }

    #[test]
    fn host_facts_are_populated_on_linux() {
        let h = host();
        assert!(h["arch"].is_string());
        assert!(h["cpus"].as_u64().unwrap_or(0) >= 1);
        assert!(h["kernel"].is_string());
        assert!(h["root"].is_boolean());
    }
}