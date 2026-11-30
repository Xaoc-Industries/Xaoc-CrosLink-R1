use super::{boardv2, config::Config, spec::{ ML_DSA_87_PUB_SIZE}};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa87, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path, time::{Duration, Instant}};
use zeroize::{Zeroize, Zeroizing};

const AUTH_CONTEXT: &[u8] = b"QCtrl/v1/auth";
const CMD_CONTEXT: &[u8] = b"QNyx/v1/command";
const ML_DSA_87_SIG_SIZE: usize = 4627;
const ML_DSA_87_PRIV_SIZE: usize = 4896;
const RESYNC_GAP: Duration = Duration::from_secs(10);

type SecretKeyBytes = Zeroizing<Vec<u8>>;

#[derive(Deserialize)]
struct Msg {
    id: i64,
    sender_user_id: String,
    body: String,
}

fn ml_dsa_generator() -> Result<(SecretKeyBytes, Vec<u8>)> {
    let sk = <SigningKey<MlDsa87> as ml_dsa::Generate>::try_generate()
        .map_err(|_| anyhow!("OS RNG failed during ML-DSA-87 key generation"))?;
    let public = <SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode().to_vec();
    #[allow(deprecated)]
    let mut exp = sk.expanded_key().to_expanded();
    let secret = Zeroizing::new(exp.as_slice().to_vec());
    exp.as_mut_slice().zeroize();
    if secret.len() != ML_DSA_87_PRIV_SIZE || public.len() != ML_DSA_87_PUB_SIZE {
        bail!("unexpected ML-DSA-87 key sizes");
    }
    Ok((secret, public))
}

fn hash_pubkey(pk: &[u8]) -> String {
    hex::encode(Sha256::digest(pk))
}

fn sign_raw(sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let mut exp = ExpandedSigningKeyBytes::<MlDsa87>::try_from(sk).map_err(|_| anyhow!("invalid private key size"))?;
    #[allow(deprecated)]
    let key = ExpandedSigningKey::<MlDsa87>::from_expanded(&exp);
    exp.as_mut_slice().zeroize();
    let sig = key.sign_deterministic(msg, ctx).map_err(|_| anyhow!("signing failed"))?;
    Ok(sig.encode().to_vec())
}

pub fn command_signed_bytes(target_pubkey: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut m = format!("QNyx/v1/command\n{}\n", hash_pubkey(target_pubkey)).into_bytes();
    m.extend_from_slice(payload);
    m
}

pub fn rotation_signed_bytes(target_pubkey: &[u8], old_pubkey: &[u8], new_pubkey: &[u8]) -> Vec<u8> {
    format!("QNyx/v1/rotate-controller\n{}\n{}\n{}", hash_pubkey(target_pubkey), hash_pubkey(old_pubkey), hash_pubkey(new_pubkey)).into_bytes()
}

pub fn sign_command(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    sign_raw(sk, msg, CMD_CONTEXT)
}

pub fn verify_command(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if pubkey.len() != ML_DSA_87_PUB_SIZE {
        bail!("public key is {} bytes, expected {ML_DSA_87_PUB_SIZE}", pubkey.len());
    }
    if sig.len() != ML_DSA_87_SIG_SIZE {
        bail!("signature is {} bytes, expected {ML_DSA_87_SIG_SIZE}", sig.len());
    }
    let epk = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(pubkey).map_err(|_| anyhow!("invalid public key encoding"))?;
    let esig = ml_dsa::EncodedSignature::<MlDsa87>::try_from(sig).map_err(|_| anyhow!("invalid signature encoding"))?;
    let sig = ml_dsa::Signature::<MlDsa87>::decode(&esig).ok_or_else(|| anyhow!("invalid signature"))?;
    if VerifyingKey::<MlDsa87>::decode(&epk).verify_with_context(msg, CMD_CONTEXT, &sig) {
        Ok(())
    } else {
        bail!("signature does not verify")
    }
}

pub struct Identity {
    secret: SecretKeyBytes,
    public: Vec<u8>,
}

impl Identity {
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (priv_path, pub_path) = (dir.join("qnyxd.priv"), dir.join("qnyxd.pub"));
        if priv_path.exists() && pub_path.exists() {
            let secret = Zeroizing::new(fs::read(&priv_path)?);
            let public = fs::read(&pub_path)?;
            if secret.len() != ML_DSA_87_PRIV_SIZE || public.len() != ML_DSA_87_PUB_SIZE {
                bail!("identity files in {} have unexpected sizes", dir.display());
            }
            return Ok(Identity { secret, public });
        }
        let (secret, public) = ml_dsa_generator()?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&priv_path)
            .with_context(|| format!("create {}", priv_path.display()))?;
        f.write_all(&secret)?;
        f.sync_all()?;
        fs::write(&pub_path, &public)?;
        Ok(Identity { secret, public })
    }

    pub fn pubkey_b64(&self) -> String {
        B64.encode(&self.public)
    }

    pub fn pubkey_bytes(&self) -> &[u8] {
        &self.public
    }
}


#[derive(Debug)]
struct HttpStatus(u16);

impl std::fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "board returned HTTP status {}", self.0)
    }
}

impl std::error::Error for HttpStatus {}

struct Reply {
    status: u16,
    last_id: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    fn ok(self) -> Result<Reply> {
        if (200..300).contains(&self.status) {
            Ok(self)
        } else {
            Err(HttpStatus(self.status).into())
        }
    }

    fn json<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}


#[derive(Clone)]
struct Client {
    agent: ureq::Agent,
    api_key: Option<String>,
}

impl Client {
    fn new(api_key: Option<&str>) -> Result<Client> {
        Self::with_ca(api_key, None)
    }

    fn with_ca(api_key: Option<&str>, ca: Option<&[u8]>) -> Result<Client> {
        let api_key = match api_key.map(str::trim) {
            Some(k) if k.bytes().any(|b| b < 0x20 || b == 0x7f) => bail!("api_key contains invalid header characters"),
            Some(k) => Some(k.to_owned()),
            None => None,
        };
        let mut b = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false);
        if let Some(ca) = ca {
            let roots: Vec<ureq::tls::Certificate<'static>> = qtls::parse_ca(ca)
                .map_err(|e| anyhow!("qctrl_ca_file: {e}"))?
                .into_iter()
                .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
                .collect();
            b = b.tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::Rustls)
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
                    .unversioned_rustls_crypto_provider(qtls::client_provider_arc())
                    .build(),
            );
        }
        let agent: ureq::Agent = b.build().into();
        Ok(Client { agent, api_key })
    }

    fn dress<B>(&self, mut r: ureq::RequestBuilder<B>, token: Option<&str>) -> ureq::RequestBuilder<B> {
        if let Some(k) = &self.api_key {
            r = r.header("X-API-Key", k);
        }
        if let Some(t) = token {
            r = r.header("Authorization", format!("Bearer {t}"));
        }
        r
    }

    fn finish(mut resp: ureq::http::Response<ureq::Body>) -> Result<Reply> {
        let status = resp.status().as_u16();
        let last_id = resp.headers().get("x-last-id").and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = resp.body_mut().read_to_vec()?;
        Ok(Reply { status, last_id, body })
    }

    fn get(&self, url: &str, token: Option<&str>) -> Result<Reply> {
        Self::finish(self.dress(self.agent.get(url), token).call()?)
    }

    fn post(&self, url: &str, token: Option<&str>, body: &Value) -> Result<Reply> {
        let r = self.dress(self.agent.post(url), token).header("Content-Type", "application/json");
        Self::finish(r.send(serde_json::to_vec(body)?)?)
    }

    fn put(&self, url: &str, token: Option<&str>, body: &Value) -> Result<Reply> {
        let r = self.dress(self.agent.put(url), token).header("Content-Type", "application/json");
        Self::finish(r.send(serde_json::to_vec(body)?)?)
    }
}

fn json_of<T: DeserializeOwned>(r: Result<Reply>) -> Result<T> {
    r?.ok()?.json()
}

fn field(v: &Value, k: &str) -> Result<String> {
    v[k].as_str().map(str::to_owned).ok_or_else(|| anyhow!("response is missing \"{k}\""))
}

pub fn is_unauthorized(e: &anyhow::Error) -> bool {
    e.downcast_ref::<HttpStatus>().map_or(false, |s| s.0 == 401 || s.0 == 403)
}

struct Session {
    token: String,
    user_id: String,
}

fn sign_in(http: &Client, base: &str, id: &Identity, code: Option<&str>) -> Result<Option<Session>> {
    let (purpose, miss) = match code {
        None => ("login", 401u16),
        Some(_) => ("register", 409u16),
    };
    let pk = id.pubkey_b64();
    let c: Value = json_of(http.post(&format!("{base}/v1/challenge"), None, &json!({ "pubkey": pk, "purpose": purpose })))?;
    let (cid, nonce) = (field(&c, "challenge_id")?, field(&c, "nonce")?);
    let msg = format!("QCtrl/v1/mldsa-auth\n{purpose}\n{}\n{cid}\n{nonce}", hash_pubkey(&id.public));
    let signature = B64.encode(sign_raw(&id.secret, msg.as_bytes(), AUTH_CONTEXT)?);
    let mut body = json!({ "pubkey": pk, "challenge_id": cid, "signature": signature });
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    let r = http.put(&format!("{base}/v1/{purpose}"), None, &body)?;
    if r.status == miss {
        return Ok(None);
    }
    let v: Value = r.ok()?.json()?;
    Ok(Some(Session { token: field(&v, "access_token")?, user_id: field(&v, "user_id")? }))
}

fn decode_pk(b64: &str, what: &str) -> Result<Vec<u8>> {
    let k = B64.decode(b64.trim()).with_context(|| format!("{what} is not base64"))?;
    if k.len() != ML_DSA_87_PUB_SIZE {
        bail!("{what} is {} bytes, expected {ML_DSA_87_PUB_SIZE}", k.len());
    }
    Ok(k)
}

pub struct Channel {
    http: Client,
    msgs: String,
    auth: String,
    token: String,
    peer: String,
    board_id: String,
    my_sk: SecretKeyBytes,
    my_pk: Vec<u8>,
    peer_pk: Vec<u8>,
    initiator: bool,
    keys: Option<boardv2::Keys>,
    pending: Option<boardv2::Pending>,
    last_init: Option<Vec<u8>>,
    msg_cur: i64,
    auth_cur: i64,
    hs_at: Instant,
    pub epoch: u64,
    pub skipped: u64,
}

impl Channel {
    pub fn establish(cfg: &Config, id: &Identity, pinned: Option<&[u8]>, origin: Option<&[u8]>) -> Result<Channel> {
        let base = cfg.api_base.trim_end_matches('/');
        let lower = base.to_ascii_lowercase();
        let loopback_http = lower.starts_with("http://127.0.0.1") || lower.starts_with("http://localhost") || lower.starts_with("http://[::1]");
        if !lower.starts_with("https://") && !loopback_http { bail!("QCtrl API must use HTTPS unless it is bound to loopback"); }
        if loopback_http {
            let authority = lower.strip_prefix("http://").unwrap_or_default().split('/').next().unwrap_or_default();
            if !(authority == "localhost" || authority.starts_with("localhost:") || authority == "127.0.0.1" || authority.starts_with("127.0.0.1:") || authority == "[::1]" || authority.starts_with("[::1]:")) { bail!("non-loopback HTTP API endpoint is not permitted"); }
        }
        let configured = match &cfg.controller_pubkey {
            Some(k) => Some(decode_pk(k, "controller_pubkey")?),
            None => None,
        };
        let expected: Option<Vec<u8>> = match (pinned, configured) {
            (Some(p), Some(c)) if p != c.as_slice() && origin != Some(c.as_slice()) => {
                bail!("the pinned controller differs from controller_pubkey; delete controller.json to re-pin deliberately")
            }
            (Some(p), _) => Some(p.to_vec()),
            (None, c) => c,
        };

        let ca = cfg.qctrl_ca()?;
        if lower.starts_with("https://") && ca.is_none() {
            bail!("qctrl_ca_file is required for an https:// api_base: QNyx pins the private QCtrl CA and trusts no other authority");
        }
        let http = Client::with_ca(cfg.api_key.as_deref(), ca.as_deref())?;
        let code = cfg.access_code()?;

        let s = match sign_in(&http, base, id, None)? {
            Some(s) => s,
            None => sign_in(&http, base, id, Some(code.as_str()))?.context("board rejected both login and register for this identity")?,
        };

        let (board_id, peer, peer_pk) = loop {
            let v: Value = json_of(http.put(&format!("{base}/v1/join"), Some(&s.token), &json!({ "code": code })))?;
            if let Some(p) = v["peers"].get(0) {
                break (field(&v, "board_id")?, field(p, "user_id")?, field(p, "identity_public_key")?);
            }
            if !super::sleep_interruptible(Duration::from_secs(3)) {
                bail!("stop requested while waiting for the peer to join");
            }
        };
        let peer_pk = decode_pk(&peer_pk, "board peer identity key")?;
        if let Some(want) = &expected {
            if *want != peer_pk {
                bail!(
                    "board peer {} is not the pinned/configured controller {}; refusing the session",
                    &hash_pubkey(&peer_pk)[..16],
                    &hash_pubkey(want)[..16]
                );
            }
        }

        let mut ch = Channel {
            http,
            msgs: format!("{base}/v1/boards/{board_id}/messages"),
            auth: format!("{base}/v1/boards/{board_id}/auth"),
            token: s.token,
            initiator: s.user_id < peer,
            peer,
            board_id,
            my_sk: id.secret.clone(),
            my_pk: id.public.clone(),
            peer_pk,
            keys: None,
            pending: None,
            last_init: None,
            msg_cur: 0,
            auth_cur: 0,
            hs_at: Instant::now(),
            epoch: 0,
            skipped: 0,
        };
        if ch.initiator {
            ch.start()?;
        }
        Ok(ch)
    }

    pub fn ready(&self) -> bool {
        self.keys.is_some()
    }

    pub fn initiator(&self) -> bool {
        self.initiator
    }

    pub fn board_id(&self) -> &str {
        &self.board_id
    }

    pub fn peer_key(&self) -> &[u8] {
        &self.peer_pk
    }

    pub fn handshake_age_secs(&self) -> u64 {
        self.hs_at.elapsed().as_secs()
    }

    fn get(&self, url: &str, after: i64) -> Result<Vec<Msg>> {
        json_of(self.http.get(&format!("{url}?after={after}"), Some(&self.token)))
    }

    fn put(&self, url: &str, body: String) -> Result<Reply> {
        self.http.put(url, Some(&self.token), &json!({ "body": body }))?.ok()
    }

    fn latest(&self, url: &str) -> Result<i64> {
        let r = self.http.get(&format!("{url}?after=latest"), Some(&self.token))?;
        if (200..300).contains(&r.status) {
            if let Some(v) = r.last_id.as_deref().and_then(|v| v.parse().ok()) {
                return Ok(v);
            }
        }
        let mut cur = 0i64;
        loop {
            match self.get(url, cur)?.iter().map(|m| m.id).max() {
                Some(m) => cur = cur.max(m),
                None => return Ok(cur),
            }
        }
    }

    fn start(&mut self) -> Result<()> {
        self.keys = None;
        self.pending = None;
        self.msg_cur = self.latest(&self.msgs)?;
        let (init, pending) = boardv2::initiate(&self.board_id, &self.my_sk, &self.my_pk, &self.peer_pk)?;
        let v: Value = self.put(&self.auth, B64.encode(&init))?.json()?;
        self.auth_cur = v["id"].as_i64().context("auth post returned no id")?;
        self.hs_at = Instant::now();
        self.pending = Some(pending);
        Ok(())
    }

    fn adopt(&mut self, body: &[u8]) -> Result<()> {
        let p = self.pending.as_ref().context("no outstanding handshake")?;
        let keys = boardv2::finish(p, &self.board_id, &self.my_pk, &self.peer_pk, body, boardv2::Role::Agent)?;
        self.keys = Some(keys);
        self.pending = None;
        self.epoch += 1;
        self.hs_at = Instant::now();
        Ok(())
    }

    fn answer(&mut self, init: Vec<u8>) -> Result<()> {
        let (resp, keys) = match boardv2::respond(&self.board_id, &self.my_sk, &self.my_pk, &self.peer_pk, &init, boardv2::Role::Agent) {
            Ok(x) => x,
            Err(e) => {
                crate::log_message(&format!("[qnyxd] ignoring unauthenticated handshake request: {e:#}"));
                return Ok(());
            }
        };
        self.keys = None;
        self.msg_cur = self.latest(&self.msgs)?;
        self.put(&self.auth, B64.encode(resp))?;
        self.keys = Some(keys);
        self.last_init = Some(init);
        self.epoch += 1;
        self.hs_at = Instant::now();
        Ok(())
    }

    pub fn send(&mut self, plaintext: &[u8]) -> Result<()> {
        let keys = self.keys.as_mut().context("handshake not complete")?;
        let frame = keys.seal(plaintext)?;
        self.put(&self.msgs, B64.encode(frame))?;
        Ok(())
    }

    pub fn poll(&mut self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        if self.keys.is_some() {
            let mut ms = self.get(&self.msgs, self.msg_cur)?;
            ms.sort_by_key(|m| m.id);
            let (mut cur, mut bad) = (self.msg_cur, 0u64);
            if let Some(keys) = self.keys.as_mut() {
                for m in ms {
                    cur = cur.max(m.id);
                    if m.sender_user_id == self.peer {
                        match B64.decode(&m.body).map_err(anyhow::Error::from).and_then(|p| keys.open(&p)) {
                            Ok(pt) => out.push(pt),
                            Err(_) => bad += 1,
                        }
                    }
                }
            }
            self.msg_cur = cur;
            self.skipped += bad;
            if bad > 0 && out.is_empty() && self.hs_at.elapsed() > RESYNC_GAP {
                crate::log_message("[qnyxd] undecryptable peer traffic; renegotiating the channel key");
                if self.initiator {
                    self.start()?;
                } else if let Some(init) = self.last_init.clone() {
                    self.answer(init)?;
                }
            }
        }

        let a = self.get(&self.auth, self.auth_cur)?;
        if let Some(top) = a.iter().map(|m| m.id).max() {
            if let Some(m) = a.iter().filter(|m| m.sender_user_id == self.peer).max_by_key(|m| m.id) {
                match B64.decode(&m.body) {
                    Ok(b) if self.initiator => {
                        if let Err(e) = self.adopt(&b) {
                            crate::log_message(&format!("[qnyxd] ignoring unauthenticated handshake reply: {e:#}"));
                        }
                    }
                    Ok(b) => self.answer(b)?,
                    Err(_) => crate::log_message("[qnyxd] ignoring non-base64 handshake message"),
                }
            }
            self.auth_cur = top;
        }
        Ok(out)
    }
}
#[cfg(test)]
mod http_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    
    fn serve(status: &'static str, extra: &'static str, body: &'static str) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let want = text[..h]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if buf.len() >= h + 4 + want {
                        break;
                    }
                }
            }
            tx.send(String::from_utf8_lossy(&buf).to_string()).unwrap();
            let resp = format!("HTTP/1.1 {status}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            s.write_all(resp.as_bytes()).unwrap();
        });
        (url, rx)
    }

    #[test]
    fn get_sends_auth_headers_and_parses_json() {
        let (url, rx) = serve("200 OK", "X-Last-Id: 42\r\n", r#"[{"id":7,"sender_user_id":"u","body":"b"}]"#);
        let c = Client::new(Some(" key123 ")).unwrap();
        let r = c.get(&format!("{url}/v1/boards/x/messages?after=latest"), Some("tok")).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.last_id.as_deref(), Some("42"));
        let msgs: Vec<Msg> = r.ok().unwrap().json().unwrap();
        assert_eq!(msgs[0].id, 7);
        let req = rx.recv().unwrap().to_ascii_lowercase();
        assert!(req.starts_with("get /v1/boards/x/messages?after=latest "), "{req}");
        assert!(req.contains("authorization: bearer tok\r\n"), "{req}");
        assert!(req.contains("x-api-key: key123\r\n"), "{req}");
    }

    #[test]
    fn put_sends_json_body() {
        let (url, rx) = serve("200 OK", "", r#"{"id":1}"#);
        let c = Client::new(None).unwrap();
        let v: Value = json_of(c.put(&format!("{url}/m"), Some("t"), &json!({ "body": "abc" }))).unwrap();
        assert_eq!(v["id"], 1);
        let req = rx.recv().unwrap();
        assert!(req.starts_with("PUT /m "), "{req}");
        assert!(req.to_ascii_lowercase().contains("content-type: application/json"));
        assert!(req.ends_with(r#"{"body":"abc"}"#), "{req}");
        assert!(!req.to_ascii_lowercase().contains("x-api-key"));
    }

    #[test]
    fn statuses_are_classified_not_swallowed() {
        for (status, unauthorized) in [("401 Unauthorized", true), ("403 Forbidden", true), ("500 Internal Server Error", false)] {
            let (url, _rx) = serve(status, "", "{}");
            let e = json_of::<Value>(Client::new(None).unwrap().get(&format!("{url}/x"), None)).unwrap_err();
            assert_eq!(is_unauthorized(&e), unauthorized, "{status}: {e:#}");
        }
        
        let (url, _rx) = serve("409 Conflict", "", "{}");
        let r = Client::new(None).unwrap().put(&format!("{url}/v1/register"), None, &json!({})).unwrap();
        assert_eq!(r.status, 409);
    }

    #[test]
    fn rejects_header_injection_in_api_key() {
        assert!(Client::new(Some("a\r\nX-Evil: 1")).is_err());
    }

    #[test]
    fn connection_failure_is_an_error_not_a_panic() {
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        assert!(Client::new(None).unwrap().get(&format!("{dead}/x"), None).is_err());
    }
}
