use super::config::Config;
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fmt,
    net::Ipv4Addr,
    path::{Component, PathBuf},
};

pub const ML_DSA_87_PUB_SIZE: usize = 2592;
const MAX_KEYS_PER_SERVER: usize = 4096;
const MAX_ENTRIES: usize = 64;
const MAX_COMMANDS: usize = 32;
const MAX_ROUTES: usize = 64;
pub const MAX_EXEC_CMD_BYTES: usize = 4096;

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Cidr {
    net: u32,
    prefix: u8,
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) }
}

impl Cidr {
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Cidr {
        let prefix = prefix.min(32);
        Cidr { net: u32::from(ip) & mask(prefix), prefix }
    }

    pub fn parse(s: &str) -> Result<Cidr> {
        let s = s.trim();
        let (ip, len) = s.split_once('/').ok_or_else(|| anyhow!("{s:?} is not a CIDR network (expected a.b.c.d/len)"))?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| anyhow!("{s:?}: not an IPv4 address"))?;
        let len: u8 = len.parse().map_err(|_| anyhow!("{s:?}: bad prefix length"))?;
        if len > 32 {
            bail!("{s:?}: prefix length {len} out of range 0-32");
        }
        let c = Cidr::new(ip, len);
        if c.net != u32::from(ip) {
            bail!("{s:?} has host bits set (did you mean {c}?)");
        }
        Ok(c)
    }

    pub fn overlaps(&self, o: &Cidr) -> bool {
        (self.net ^ o.net) & mask(self.prefix.min(o.prefix)) == 0
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.net), self.prefix)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RawRoute {
    pub pubkey: String,
    pub subnets: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RawServer {
    pub server_id: u32,
    pub key_port: u32,
    pub approved_pubkeys_dir: String,
    #[serde(default)]
    pub approved_pubkeys: Vec<String>,
    #[serde(default)]
    pub routes: Vec<RawRoute>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RawClient {
    pub peer: String,
    pub key_port: u32,
    #[serde(default)]
    pub data_port: Option<u32>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub cover: bool,
    #[serde(default)]
    pub full_tunnel: bool,
    #[serde(default)]
    pub server_pubkey: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    GetConfig,
    RestartClient { peer: String, key_port: u32 },
    Rekey { peer: String, key_port: u32 },
    RestartServer { server_id: u32 },
    Kick { server_id: u32, #[serde(default)] net_id: Option<u32> },
    
    
    
    Exec { cmd: String },
    RotateController { pubkey: String, sig: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    #[serde(default)]
    pub seq: Option<u64>,
    pub server: Option<Vec<RawServer>>,
    pub client: Option<Vec<RawClient>>,
    #[serde(default)]
    pub commands: Vec<Command>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub server: Vec<RawServer>,
    #[serde(default)]
    pub client: Vec<RawClient>,
}

impl State {
    pub fn merged(&self, d: &Document) -> State {
        State {
            server: d.server.clone().unwrap_or_else(|| self.server.clone()),
            client: d.client.clone().unwrap_or_else(|| self.client.clone()),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.server.is_empty() && self.client.is_empty()
    }

    pub fn sha256(&self) -> String {
        hex::encode(Sha256::digest(serde_json::to_vec(self).unwrap_or_default()))
    }

    pub fn config_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}



pub fn read_only(cmds: &[Command]) -> bool {
    cmds.iter().all(|c| matches!(c, Command::Status | Command::GetConfig))
}

#[derive(Clone)]
pub struct Server {
    pub enabled: bool,
    pub id: u8,
    pub key_port: u16,
    pub keys_dir: PathBuf,
    pub keys: Vec<Vec<u8>>,
    pub routes: Vec<(Vec<u8>, Vec<Cidr>)>,
}

#[derive(Clone, PartialEq)]
pub struct Client {
    pub enabled: bool,
    pub peer: String,
    pub key_port: u16,
    pub data_port: Option<u16>,
    pub mtu: u16,
    pub cover: bool,
    pub full_tunnel: bool,
    pub server_pubkey: Option<Vec<u8>>,
    pub routes: Vec<Cidr>,
}

impl Client {
    pub fn same_link(&self, o: &Client) -> bool {
        let mut a = self.clone();
        a.routes = o.routes.clone();
        a == *o
    }
}

pub struct Plan {
    pub servers: Vec<Server>,
    pub clients: Vec<Client>,
}

fn port(v: u32, what: &str) -> Result<u16> {
    if (1..=65535).contains(&v) {
        Ok(v as u16)
    } else {
        bail!("{what}: port {v} out of range 1-65535")
    }
}

fn byte(v: u32, what: &str, name: &str) -> Result<u8> {
    u8::try_from(v).map_err(|_| anyhow!("{what}: {name} {v} out of range 0-255"))
}

pub fn decode_key(s: &str, what: &str) -> Result<Vec<u8>> {
    let raw = B64.decode(s.trim()).map_err(|e| anyhow!("{what}: not valid base64 ({e})"))?;
    if raw.len() != ML_DSA_87_PUB_SIZE {
        bail!("{what}: decodes to {} bytes, an ML-DSA-87 public key is {ML_DSA_87_PUB_SIZE}", raw.len());
    }
    Ok(raw)
}

fn keys_dir(p: &str, cfg: &Config, what: &str) -> Result<PathBuf> {
    let path = PathBuf::from(p);
    if !path.is_absolute() {
        bail!("{what}: approved_pubkeys_dir must be absolute");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        bail!("{what}: approved_pubkeys_dir must not contain '.' or '..'");
    }
    if cfg.state_dir.starts_with(&path) {
        bail!("{what}: approved_pubkeys_dir must not be, or contain, the daemon state directory");
    }
    if !path.starts_with(&cfg.keys_root) || path == cfg.keys_root {
        bail!("{what}: approved_pubkeys_dir must be a directory strictly below {}", cfg.keys_root.display());
    }
    Ok(path)
}

fn ipv4(s: &str, what: &str) -> Result<String> {
    s.trim()
        .parse::<Ipv4Addr>()
        .map(|ip| ip.to_string())
        .map_err(|_| anyhow!("{what}: peer must be an IPv4 address, got {s:?}"))
}


fn check_route(c: Cidr, w: &str) -> Result<()> {
    if c.prefix < 8 {
        bail!("{w}: {c} is too broad (minimum prefix /8; default routing is what full_tunnel is for)");
    }
    let first = (c.net >> 24) as u8;
    if first == 0 || first == 127 || first >= 224 {
        bail!("{w}: {c} is not a routable unicast network");
    }
    if c.overlaps(&Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16)) {
        bail!("{w}: {c} overlaps link-local 169.254.0.0/16");
    }
    Ok(())
}

fn parse_subnets(list: &[String], w: &str) -> Result<Vec<Cidr>> {
    if list.len() > MAX_ROUTES {
        bail!("{w}: too many subnets (max {MAX_ROUTES})");
    }
    let mut out = Vec::new();
    for (i, s) in list.iter().enumerate() {
        let w = format!("{w}[{i}]");
        let c = Cidr::parse(s).map_err(|e| anyhow!("{w}: {e}"))?;
        check_route(c, &w)?;
        out.push(c);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn check_commands(cmds: &[Command]) -> Result<()> {
    if cmds.len() > MAX_COMMANDS {
        bail!("too many commands (max {MAX_COMMANDS})");
    }
    for (i, c) in cmds.iter().enumerate() {
        let w = format!("commands[{i}]");
        match c {
            Command::Status | Command::GetConfig => {}
            Command::RestartClient { peer, key_port } | Command::Rekey { peer, key_port } => {
                ipv4(peer, &w)?;
                port(*key_port, &w)?;
            }
            Command::RestartServer { server_id } => {
                byte(*server_id, &w, "server_id")?;
            }
            Command::Kick { server_id, net_id } => {
                byte(*server_id, &w, "server_id")?;
                if let Some(n) = net_id {
                    byte(*n, &w, "net_id")?;
                }
            }
            Command::Exec { cmd } => {
                if cmd.trim().is_empty() {
                    bail!("{w}: cmd must not be empty");
                }
                if cmd.len() > MAX_EXEC_CMD_BYTES {
                    bail!("{w}: cmd is {} bytes, max {MAX_EXEC_CMD_BYTES}", cmd.len());
                }
                if cmd.contains('\0') {
                    bail!("{w}: cmd must not contain a NUL byte");
                }
            }
            Command::RotateController { pubkey, sig } => {
                decode_key(pubkey, &format!("{w}: pubkey"))?;
                if B64.decode(sig.trim()).map_or(true, |s| s.is_empty()) {
                    bail!("{w}: sig must be non-empty base64");
                }
                if cmds.len() != 1 {
                    bail!("{w}: rotate_controller must be the only command in its document");
                }
            }
        }
    }
    Ok(())
}

pub fn validate(state: &State, cfg: &Config) -> Result<Plan> {
    if state.server.len() > MAX_ENTRIES || state.client.len() > MAX_ENTRIES {
        bail!("too many entries (max {MAX_ENTRIES} per section)");
    }

    let mut servers = Vec::new();
    let (mut ids, mut ports, mut dirs) = (HashSet::new(), HashSet::new(), HashSet::new());
    for (i, s) in state.server.iter().enumerate() {
        let w = format!("server[{i}]");
        let id = byte(s.server_id, &w, "server_id")?;
        if !ids.insert(id) {
            bail!("{w}: duplicate server_id {id}");
        }
        let key_port = port(s.key_port, &w)?;
        if !ports.insert(key_port) {
            bail!("{w}: key_port {key_port} already used by another server entry");
        }
        let dir = keys_dir(&s.approved_pubkeys_dir, cfg, &w)?;
        if !dirs.insert(dir.clone()) {
            bail!("{w}: approved_pubkeys_dir shared with another server entry");
        }
        if s.approved_pubkeys.len() > MAX_KEYS_PER_SERVER {
            bail!("{w}: too many approved_pubkeys (max {MAX_KEYS_PER_SERVER})");
        }
        let mut keys = Vec::new();
        for (k, b64) in s.approved_pubkeys.iter().enumerate() {
            keys.push(decode_key(b64, &format!("{w}.approved_pubkeys[{k}]"))?);
        }
        keys.sort();
        keys.dedup();
        let mut routes: Vec<(Vec<u8>, Vec<Cidr>)> = Vec::new();
        if s.routes.len() > MAX_ENTRIES {
            bail!("{w}: too many routes entries (max {MAX_ENTRIES})");
        }
        for (r, rt) in s.routes.iter().enumerate() {
            let rw = format!("{w}.routes[{r}]");
            let key = decode_key(&rt.pubkey, &format!("{rw}.pubkey"))?;
            if !keys.contains(&key) {
                bail!("{rw}: pubkey is not in approved_pubkeys");
            }
            let subs = parse_subnets(&rt.subnets, &format!("{rw}.subnets"))?;
            for c in &subs {
                if c.overlaps(&Cidr::new(Ipv4Addr::new(10, id, 0, 0), 16)) {
                    bail!("{rw}: {c} overlaps this server's tunnel space 10.{id}.0.0/16");
                }
            }
            match routes.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => {
                    v.extend(subs);
                    v.sort();
                    v.dedup();
                }
                None => routes.push((key, subs)),
            }
        }
        servers.push(Server { enabled: s.enabled, id, key_port, keys_dir: dir, keys, routes });
    }

    let mut clients = Vec::new();
    let mut seen = HashSet::new();
    let mut full = 0;
    for (i, c) in state.client.iter().enumerate() {
        let w = format!("client[{i}]");
        let peer = ipv4(&c.peer, &w)?;
        let key_port = port(c.key_port, &w)?;
        if !seen.insert((peer.clone(), key_port)) {
            bail!("{w}: duplicate client {peer}:{key_port}");
        }
        let data_port = c.data_port.map(|p| port(p, &format!("{w}.data_port"))).transpose()?;
        let mtu = c.mtu.unwrap_or(1410);
        if !(600..=1410).contains(&mtu) {
            bail!("{w}: mtu {mtu} out of range 600-1410");
        }
        full += (c.full_tunnel && c.enabled) as u32;
        let server_pubkey = c.server_pubkey.as_ref().map(|s| decode_key(s, &format!("{w}.server_pubkey"))).transpose()?;
        let routes = parse_subnets(&c.routes, &format!("{w}.routes"))?;
        clients.push(Client {
            enabled: c.enabled,
            peer,
            key_port,
            data_port,
            mtu: mtu as u16,
            cover: c.cover,
            full_tunnel: c.full_tunnel,
            server_pubkey,
            routes,
        });
    }
    if full > 1 {
        bail!("only one client may set full_tunnel (it owns the default route and kill switch)");
    }

    let mut owned: Vec<(Cidr, String)> = Vec::new();
    for s in servers.iter().filter(|s| s.enabled) {
        for (n, (_, subs)) in s.routes.iter().enumerate() {
            owned.extend(subs.iter().map(|c| (*c, format!("server {} client #{n}", s.id))));
        }
    }
    for c in clients.iter().filter(|c| c.enabled) {
        owned.extend(c.routes.iter().map(|r| (*r, format!("client {}:{}", c.peer, c.key_port))));
    }
    for (i, (a, an)) in owned.iter().enumerate() {
        for (b, bn) in &owned[i + 1..] {
            if an != bn && a.overlaps(b) {
                bail!("routed subnets overlap: {a} ({an}) and {b} ({bn})");
            }
        }
    }
    if full > 0 && !owned.is_empty() {
        bail!("routes cannot be combined with full_tunnel on the same device");
    }
    Ok(Plan { servers, clients })
}

#[cfg(test)]
mod route_tests {
    use super::*;

    fn cfg() -> Config {
        toml::from_str("").unwrap()
    }
    fn key(n: u8) -> String {
        B64.encode(vec![n; ML_DSA_87_PUB_SIZE])
    }
    fn server(routes: Vec<RawRoute>) -> RawServer {
        RawServer {
            server_id: 10,
            key_port: 443,
            approved_pubkeys_dir: "/etc/qnyx/k/s10".into(),
            approved_pubkeys: vec![key(1), key(2)],
            routes,
            enabled: true,
        }
    }
    fn client(routes: &[&str]) -> RawClient {
        RawClient {
            peer: "192.0.2.10".into(),
            key_port: 443,
            data_port: None,
            mtu: None,
            cover: false,
            full_tunnel: false,
            server_pubkey: None,
            routes: routes.iter().map(|s| s.to_string()).collect(),
            enabled: true,
        }
    }
    fn plan(server: Vec<RawServer>, client: Vec<RawClient>) -> Result<Plan> {
        validate(&State { server, client }, &cfg())
    }
    fn route(k: u8, subs: &[&str]) -> RawRoute {
        RawRoute { pubkey: key(k), subnets: subs.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn cidr_parse_and_overlap() {
        assert_eq!(Cidr::parse("192.168.60.0/24").unwrap().to_string(), "192.168.60.0/24");
        assert!(Cidr::parse("192.168.60.1/24").is_err());
        assert!(Cidr::parse("192.168.60.0").is_err());
        assert!(Cidr::parse("192.168.60.0/33").is_err());
        let (a, b, c) = (Cidr::parse("192.168.0.0/16").unwrap(), Cidr::parse("192.168.60.0/24").unwrap(), Cidr::parse("192.169.0.0/24").unwrap());
        assert!(a.overlaps(&b) && b.overlaps(&a) && !a.overlaps(&c) && !b.overlaps(&c));
    }

    #[test]
    fn accepts_site_to_site_example() {
        let p = plan(vec![server(vec![route(1, &["192.168.60.0/24"])])], vec![client(&["192.168.50.0/24"])]).unwrap();
        assert_eq!(p.servers[0].routes.len(), 1);
        assert_eq!(p.clients[0].routes[0].to_string(), "192.168.50.0/24");
    }

    #[test]
    fn rejects_bad_routes() {
        for bad in ["0.0.0.0/0", "0.0.0.0/1", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/8", "10.10.0.0/16", "192.168.60.7/24"] {
            assert!(plan(vec![server(vec![route(1, &[bad])])], vec![]).is_err(), "{bad}");
        }
        assert!(plan(vec![server(vec![route(9, &["192.168.60.0/24"])])], vec![]).is_err());
        assert!(plan(vec![server(vec![route(1, &["192.168.60.0/24"]), route(2, &["192.168.60.0/25"])])], vec![]).is_err());
        assert!(plan(vec![server(vec![route(1, &["192.168.60.0/24", "192.168.60.0/25"])])], vec![]).is_ok());
        let mut c = client(&["192.168.50.0/24"]);
        c.full_tunnel = true;
        assert!(plan(vec![], vec![c]).is_err());
    }

    #[test]
    fn route_change_is_not_a_link_change() {
        let a = plan(vec![], vec![client(&["192.168.50.0/24"])]).unwrap().clients.remove(0);
        let b = plan(vec![], vec![client(&["192.168.51.0/24"])]).unwrap().clients.remove(0);
        assert!(a != b && a.same_link(&b));
        let mut c = client(&[]);
        c.cover = true;
        assert!(!a.same_link(&plan(vec![], vec![c]).unwrap().clients[0]));
    }

    #[test]
    fn state_hash_tracks_content_and_get_config_parses() {
        let a = State { server: vec![], client: vec![client(&["192.168.50.0/24"])] };
        let b = State { server: vec![], client: vec![client(&["192.168.51.0/24"])] };
        assert_eq!(a.sha256(), a.sha256());
        assert_ne!(a.sha256(), b.sha256());
        assert_eq!(a.sha256().len(), 64);
        assert_eq!(a.config_json()["client"][0]["peer"], "192.0.2.10");
        let d: Document = serde_json::from_str(r#"{"seq":3,"commands":[{"op":"get_config"},{"op":"status"}]}"#).unwrap();
        assert!(check_commands(&d.commands).is_ok());
        assert!(read_only(&d.commands));
        let d: Document = serde_json::from_str(r#"{"seq":4,"commands":[{"op":"get_config"},{"op":"kick","server_id":1}]}"#).unwrap();
        assert!(!read_only(&d.commands));
    }

    #[test]
    fn exec_command_parses_and_validates() {
        let d: Document = serde_json::from_str(r#"{"seq":5,"commands":[{"op":"exec","cmd":"uptime"}]}"#).unwrap();
        assert!(check_commands(&d.commands).is_ok());
        assert!(!read_only(&d.commands));
        let empty: Document = serde_json::from_str(r#"{"seq":6,"commands":[{"op":"exec","cmd":"   "}]}"#).unwrap();
        assert!(check_commands(&empty.commands).is_err());
        let huge: Document = serde_json::from_str(&format!(r#"{{"seq":7,"commands":[{{"op":"exec","cmd":"{}"}}]}}"#, "a".repeat(MAX_EXEC_CMD_BYTES + 1))).unwrap();
        assert!(check_commands(&huge.commands).is_err());
    }

    #[test]
    fn old_documents_still_parse() {
        let d: Document = serde_json::from_str(r#"{"seq":1,"client":[{"peer":"192.0.2.10","key_port":443}]}"#).unwrap();
        assert!(d.client.unwrap()[0].routes.is_empty());
    }
}