use super::board::{command_signed_bytes, rotation_signed_bytes, sign_command};
use super::spec::{decode_key, Document, ML_DSA_87_PUB_SIZE};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct Coded {
    pub code: &'static str,
    msg: String,
}

impl fmt::Display for Coded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Coded {}

pub fn coded(code: &'static str, msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Coded { code, msg: msg.into() })
}

pub fn code_of(e: &anyhow::Error) -> &'static str {
    e.chain().find_map(|c| c.downcast_ref::<Coded>()).map_or("rejected", |c| c.code)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: Box<RawValue>,
    #[serde(default)]
    pubkey: Option<String>,
    sig: String,
}

#[derive(Serialize, Deserialize)]
struct PinnedFile {
    pubkey: String,
    last_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
}

pub type Verifier<'a> = &'a dyn Fn(&[u8], &[u8], &[u8]) -> Result<()>;

pub struct Authenticated {
    pub payload: Vec<u8>,
    key: Vec<u8>,
}

pub struct Controller {
    path: PathBuf,
    pinned: Option<(Vec<u8>, u64)>,
    origin: Option<Vec<u8>>,
    last_accepted_unix: Option<u64>,
    accepted: u64,
}

impl Controller {
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("controller.json");
        let (pinned, origin) = match fs::read(&path) {
            Ok(b) => {
                let f: PinnedFile = serde_json::from_slice(&b)
                    .with_context(|| format!("{} is corrupt; refusing to start (delete it to re-pin a controller)", path.display()))?;
                let origin = match &f.origin {
                    Some(o) => Some(decode_key(o, "controller origin key")?),
                    None => None,
                };
                (Some((decode_key(&f.pubkey, "pinned controller key")?, f.last_seq)), origin)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(Controller { path, pinned, origin, last_accepted_unix: None, accepted: 0 })
    }

    pub fn pinned_key(&self) -> Option<Vec<u8>> {
        self.pinned.as_ref().map(|(k, _)| k.clone())
    }

    pub fn origin_key(&self) -> Option<Vec<u8>> {
        self.origin.clone()
    }

    pub fn rotate(&mut self, new_key: &[u8], new_sig: &[u8], my_pub: &[u8], configured: Option<&[u8]>, verify: Verifier) -> Result<()> {
        let (old, last) = self.pinned.clone().ok_or_else(|| coded("not_pinned", "no controller is pinned, so there is nothing to rotate"))?;
        if new_key == old.as_slice() {
            return Err(coded("same_key", "the new controller key is the key already pinned"));
        }
        verify(new_key, &rotation_signed_bytes(my_pub, &old, new_key), new_sig)
            .map_err(|e| coded("bad_signature", format!("the new controller key did not sign the rotation: {e}")))?;
        let origin = self.origin.clone().or_else(|| configured.map(<[u8]>::to_vec));
        let previous = std::mem::replace(&mut self.origin, origin);
        if let Err(e) = self.persist(new_key, last) {
            self.origin = previous;
            return Err(e);
        }
        self.pinned = Some((new_key.to_vec(), last));
        Ok(())
    }

    pub fn authenticate(&self, my_pub: &[u8], plaintext: &[u8], verify: Verifier, session_peer: &[u8]) -> Result<Authenticated> {
        let env: Envelope = serde_json::from_slice(plaintext)
            .map_err(|e| coded("bad_envelope", format!("unauthorized: expected a signed envelope {{payload,pubkey,sig}} ({e})")))?;
        let claimed = match &env.pubkey {
            Some(p) => Some(decode_key(p, "pubkey").map_err(|e| coded("bad_envelope", format!("unauthorized: {e}")))?),
            None => None,
        };
        let key = match (&self.pinned, claimed) {
            (Some((k, _)), Some(c)) if *k != c => {
                return Err(coded("wrong_signer", "unauthorized: signer is not the pinned controller"))
            }
            (Some((k, _)), _) => k.clone(),
            (None, Some(c)) => c,
            (None, None) => {
                return Err(coded(
                    "pubkey_required",
                    "unauthorized: no controller pinned yet; the first message (seq 0) must carry \"pubkey\"",
                ))
            }
        };
        if key != session_peer {
            return Err(coded("wrong_signer", "unauthorized: signer is not the key that authenticated this board session"));
        }
        let sig = B64
            .decode(env.sig.trim())
            .map_err(|e| coded("bad_signature", format!("unauthorized: sig is not valid base64 ({e})")))?;
        let payload = env.payload.get().as_bytes().to_vec();
        verify(&key, &command_signed_bytes(my_pub, &payload), &sig)
            .map_err(|e| coded("bad_signature", format!("unauthorized: {e}")))?;
        Ok(Authenticated { payload, key })
    }

    pub fn next_seq(&self) -> u64 {
        match &self.pinned {
            Some((_, last)) => last.saturating_add(1),
            None => 0,
        }
    }

    pub fn accept_seq(&mut self, auth: &Authenticated, seq: Option<u64>) -> Result<bool> {
        let seq = seq.ok_or_else(|| coded("missing_seq", "missing seq (signed commands are replay-protected by seq)"))?;
        let newly_pinned = match &self.pinned {
            None if seq == 0 => {
                self.persist(&auth.key, 0)?;
                self.pinned = Some((auth.key.clone(), 0));
                true
            }
            None => {
                return Err(coded(
                    "seq_zero_required",
                    format!("no controller pinned yet: the first message must have seq 0 (got {seq})"),
                ))
            }
            Some((_, last)) if seq > *last => {
                let key = auth.key.clone();
                self.persist(&key, seq)?;
                self.pinned = Some((key, seq));
                false
            }
            Some((_, last)) => {
                return Err(coded(
                    "stale_seq",
                    format!("stale seq {seq} (last accepted {last}; next expected {})", last.saturating_add(1)),
                ))
            }
        };
        self.last_accepted_unix = Some(unix_now());
        self.accepted += 1;
        Ok(newly_pinned)
    }

    fn persist(&self, key: &[u8], last_seq: u64) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let _ = fs::remove_file(&tmp);
        let body = serde_json::to_vec_pretty(&PinnedFile { pubkey: B64.encode(key), last_seq, origin: self.origin.as_ref().map(|o| B64.encode(o)) })?;
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        fs::rename(&tmp, &self.path).context("could not persist controller state")?;
        Ok(())
    }

    pub fn summary(&self) -> Value {
        match &self.pinned {
            Some((k, seq)) => json!({
                "pinned": true,
                "pubkey_sha256": hex::encode(Sha256::digest(k)),
                "last_seq": seq,
                "next_seq": self.next_seq(),
                "last_accepted_unix": self.last_accepted_unix,
                "accepted_since_start": self.accepted,
            }),
            None => json!({
                "pinned": false,
                "pubkey_sha256": null,
                "last_seq": null,
                "next_seq": 0,
                "last_accepted_unix": null,
                "accepted_since_start": self.accepted,
            }),
        }
    }
}

pub fn sign_cli(priv_path: &Path, pub_path: &Path, target_b64: &str, payload_path: &Path) -> Result<String> {
    let secret = Zeroizing::new(fs::read(priv_path).with_context(|| format!("read {}", priv_path.display()))?);
    let pubkey = fs::read(pub_path).with_context(|| format!("read {}", pub_path.display()))?;
    if pubkey.len() != ML_DSA_87_PUB_SIZE {
        bail!("{} is {} bytes, expected {ML_DSA_87_PUB_SIZE}", pub_path.display(), pubkey.len());
    }
    let target = decode_key(target_b64, "target daemon pubkey")?;
    let raw = fs::read_to_string(payload_path).with_context(|| format!("read {}", payload_path.display()))?;
    serde_json::from_str::<Document>(&raw).context("payload is not a valid QNyx document")?;
    let payload = serde_json::to_string(&serde_json::from_str::<Value>(&raw)?)?; 
    let sig = sign_command(&secret, &command_signed_bytes(&target, payload.as_bytes()))?;
    Ok(format!(r#"{{"payload":{payload},"pubkey":"{}","sig":"{}"}}"#, B64.encode(&pubkey), B64.encode(sig)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> Vec<u8> { vec![n; ML_DSA_87_PUB_SIZE] }
    fn fake(k: &[u8], _m: &[u8], s: &[u8]) -> Result<()> {
        if s == [k[0]] { Ok(()) } else { bail!("signature does not verify") }
    }
    fn env(k: u8, sig: u8, payload: &str, with_pub: bool) -> Vec<u8> {
        let p = if with_pub { format!(r#","pubkey":"{}""#, B64.encode(key(k))) } else { String::new() };
        format!(r#"{{"payload":{payload}{p},"sig":"{}"}}"#, B64.encode([sig])).into_bytes()
    }
    fn tmp(name: &str) -> PathBuf {
        let d = PathBuf::from(format!("/tmp/qnyx-ctl-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pin_on_seq0_then_only_that_key() {
        let d = tmp("pin");
        let mut c = Controller::load(&d).unwrap();
        let me = key(0xAA);
        assert!(c.authenticate(&me, b"{\"seq\":0}", &fake, &key(1)).is_err());
        assert!(c.authenticate(&me, &env(1, 1, r#"{"seq":0}"#, false), &fake, &key(1)).is_err());
        assert!(c.authenticate(&me, &env(1, 9, r#"{"seq":0}"#, true), &fake, &key(1)).is_err());
        let a = c.authenticate(&me, &env(1, 1, r#"{"seq":5}"#, true), &fake, &key(1)).unwrap();
        assert!(c.accept_seq(&a, Some(5)).is_err());
        assert!(!c.summary()["pinned"].as_bool().unwrap());
        let a = c.authenticate(&me, &env(1, 1, r#"{"seq":0}"#, true), &fake, &key(1)).unwrap();
        assert!(c.accept_seq(&a, Some(0)).unwrap());
        assert!(c.authenticate(&me, &env(2, 2, r#"{"seq":1}"#, true), &fake, &key(1)).is_err());
        let a = c.authenticate(&me, &env(1, 1, r#"{"seq":1}"#, false), &fake, &key(1)).unwrap();
        assert!(!c.accept_seq(&a, Some(1)).unwrap());
        assert!(c.accept_seq(&a, Some(1)).is_err());
        assert!(c.accept_seq(&a, Some(0)).is_err());
        assert!(c.accept_seq(&a, None).is_err());
        let mut c2 = Controller::load(&d).unwrap();
        assert_eq!(c2.summary()["last_seq"], 1);
        let a = c2.authenticate(&me, &env(1, 1, r#"{"seq":1}"#, false), &fake, &key(1)).unwrap();
        assert!(c2.accept_seq(&a, Some(1)).is_err());
        assert!(c2.accept_seq(&a, Some(2)).is_ok());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_session_key_can_command_or_pin() {
        let d = tmp("session");
        let mut c = Controller::load(&d).unwrap();
        let me = key(0xAA);
        assert!(c.authenticate(&me, &env(1, 1, r#"{"seq":0}"#, true), &fake, &key(2)).is_err());
        assert!(!c.summary()["pinned"].as_bool().unwrap());
        let a = c.authenticate(&me, &env(2, 2, r#"{"seq":0}"#, true), &fake, &key(2)).unwrap();
        assert!(c.accept_seq(&a, Some(0)).unwrap());
        assert_eq!(c.pinned_key(), Some(key(2)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn rotation_needs_the_old_key_session_and_a_signature_by_the_new_key() {
        let d = tmp("rotate");
        let me = key(0xAA);
        let mut c = Controller::load(&d).unwrap();
        assert!(c.rotate(&key(2), &[2], &me, None, &fake).is_err(), "nothing pinned");
        let a = c.authenticate(&me, &env(1, 1, r#"{"seq":0}"#, true), &fake, &key(1)).unwrap();
        c.accept_seq(&a, Some(0)).unwrap();
        assert!(c.rotate(&key(1), &[1], &me, Some(&key(1)), &fake).is_err(), "same key");
        assert!(c.rotate(&key(2), &[9], &me, Some(&key(1)), &fake).is_err(), "new key did not sign");
        assert_eq!(c.pinned_key(), Some(key(1)));
        let seen = std::cell::RefCell::new(Vec::new());
        let v = |k: &[u8], m: &[u8], s: &[u8]| { *seen.borrow_mut() = m.to_vec(); fake(k, m, s) };
        c.rotate(&key(2), &[2], &me, Some(&key(1)), &v).unwrap();
        assert_eq!(*seen.borrow(), rotation_signed_bytes(&me, &key(1), &key(2)));
        assert_eq!((c.pinned_key(), c.origin_key()), (Some(key(2)), Some(key(1))));
        let mut c2 = Controller::load(&d).unwrap();
        assert_eq!((c2.pinned_key(), c2.origin_key()), (Some(key(2)), Some(key(1))));
        assert!(c2.authenticate(&me, &env(1, 1, r#"{"seq":1}"#, false), &fake, &key(1)).is_err(), "old key refused");
        let a = c2.authenticate(&me, &env(2, 2, r#"{"seq":0}"#, false), &fake, &key(2)).unwrap();
        assert!(c2.accept_seq(&a, Some(0)).is_err(), "seq continues across the rotation");
        assert!(!c2.accept_seq(&a, Some(1)).unwrap());
        c2.rotate(&key(3), &[3], &me, Some(&key(1)), &fake).unwrap();
        assert_eq!(Controller::load(&d).unwrap().origin_key(), Some(key(1)), "origin stays the configured key");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupt_state_fails_closed() {
        let d = tmp("corrupt");
        fs::write(d.join("controller.json"), b"not json").unwrap();
        assert!(Controller::load(&d).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn payload_bytes_are_exactly_what_was_embedded() {
        let d = tmp("raw");
        let c = Controller::load(&d).unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let v = |_: &[u8], m: &[u8], _: &[u8]| { *seen.borrow_mut() = m.to_vec(); Ok(()) };
        c.authenticate(&key(7), &env(1, 1, r#"{ "seq" : 0,  "client":[] }"#, true), &v, &key(1)).unwrap();
        assert!(seen.borrow().ends_with(br#"{ "seq" : 0,  "client":[] }"#));
        let _ = fs::remove_dir_all(&d);
    }
}