use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use anyhow::{anyhow, bail, Result};
use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa87, VerifyingKey};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, EncapsulationKey, Kem, Key, KeyExport},
    MlKem1024,
};
use rand::{rngs::OsRng, TryRngCore};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

pub const CONTEXT: &[u8] = b"QNyx/v2/board";
const MAGIC_INIT: &[u8; 4] = b"QB2I";
const MAGIC_RESP: &[u8; 4] = b"QB2R";
const PK_LEN: usize = 2592;
const SIG_LEN: usize = 4627;
const EK_LEN: usize = 1568;
const CT_LEN: usize = 1568;
const SALT_LEN: usize = 16;
pub const INIT_LEN: usize = 4 + EK_LEN + SIG_LEN;
pub const RESP_LEN: usize = 4 + CT_LEN + SALT_LEN + SIG_LEN;
const FRAME_MIN: usize = 8 + 16;

type Decap = Box<dyn Fn(&[u8]) -> Result<Zeroizing<Vec<u8>>> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Role {
    Controller,
    Agent,
}

fn h(parts: &[&[u8]]) -> [u8; 64] {
    let mut d = Sha512::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 64]> {
    const B: usize = 128;
    let mut k = Zeroizing::new([0u8; B]);
    if key.len() > B {
        k[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; B]);
    let mut opad = Zeroizing::new([0x5cu8; B]);
    for i in 0..B {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha512::new();
    inner.update(&ipad[..]);
    inner.update(msg);
    let mut ih = Zeroizing::new([0u8; 64]);
    ih.copy_from_slice(&inner.finalize());
    let mut outer = Sha512::new();
    outer.update(&opad[..]);
    outer.update(&ih[..]);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&outer.finalize());
    out
}

pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut exp = ExpandedSigningKeyBytes::<MlDsa87>::try_from(sk).map_err(|_| anyhow!("invalid ML-DSA private key"))?;
    #[allow(deprecated)]
    let key = ExpandedSigningKey::<MlDsa87>::from_expanded(&exp);
    exp.as_mut_slice().zeroize();
    Ok(key.sign_deterministic(msg, CONTEXT).map_err(|_| anyhow!("signing failed"))?.encode().to_vec())
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN {
        bail!("bad key or signature length");
    }
    let epk = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(pk).map_err(|_| anyhow!("invalid public key encoding"))?;
    let esig = ml_dsa::EncodedSignature::<MlDsa87>::try_from(sig).map_err(|_| anyhow!("invalid signature encoding"))?;
    let sig = ml_dsa::Signature::<MlDsa87>::decode(&esig).ok_or_else(|| anyhow!("invalid signature"))?;
    if VerifyingKey::<MlDsa87>::decode(&epk).verify_with_context(msg, CONTEXT, &sig) {
        Ok(())
    } else {
        bail!("handshake signature does not verify under the expected peer key")
    }
}

fn init_signed(board: &str, pk_i: &[u8], pk_r: &[u8], ek: &[u8]) -> Vec<u8> {
    let mut m = b"QNyx/v2/board/init".to_vec();
    m.extend_from_slice(board.as_bytes());
    m.push(0);
    m.extend_from_slice(&h(&[pk_i]));
    m.extend_from_slice(&h(&[pk_r]));
    m.extend_from_slice(ek);
    m
}

fn transcript(board: &str, pk_i: &[u8], pk_r: &[u8], ek: &[u8], ct: &[u8], salt: &[u8]) -> [u8; 64] {
    h(&[b"QNyx/v2/board/transcript", board.as_bytes(), &[0], &h(&[pk_i]), &h(&[pk_r]), ek, ct, salt])
}

fn resp_signed(th: &[u8; 64]) -> Vec<u8> {
    let mut m = b"QNyx/v2/board/resp".to_vec();
    m.extend_from_slice(th);
    m
}

pub struct Keys {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_dir: &'static [u8],
    recv_dir: &'static [u8],
    send_ctr: u64,
    recv_last: u64,
}

impl Keys {
    fn derive(z: &[u8], salt: &[u8], th: &[u8; 64], role: Role) -> Keys {
        let mut d = Sha512::new();
        d.update(1u32.to_be_bytes());
        d.update(z);
        d.update(b"QNyx/v2/board/kdf");
        d.update(salt);
        d.update(th);
        let mut full = Zeroizing::new([0u8; 64]);
        full.copy_from_slice(&d.finalize());
        let master = &full[..32];
        let dk = |dir: &[u8]| {
            let mut label = b"QNyx/v2/board/key/".to_vec();
            label.extend_from_slice(dir);
            let m = hmac_sha512(master, &label);
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&m[..32]);
            k
        };
        let (c2a, a2c) = (dk(b"c2a"), dk(b"a2c"));
        match role {
            Role::Controller => Keys { send_key: c2a, recv_key: a2c, send_dir: b"c2a", recv_dir: b"a2c", send_ctr: 0, recv_last: 0 },
            Role::Agent => Keys { send_key: a2c, recv_key: c2a, send_dir: b"a2c", recv_dir: b"c2a", send_ctr: 0, recv_last: 0 },
        }
    }

    fn aad(dir: &[u8], ctr: u64) -> Vec<u8> {
        let mut a = b"QNyx/v2/board/msg/".to_vec();
        a.extend_from_slice(dir);
        a.extend_from_slice(&ctr.to_be_bytes());
        a
    }

    fn nonce(ctr: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&ctr.to_be_bytes());
        n
    }

    pub fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        self.send_ctr = self.send_ctr.checked_add(1).ok_or_else(|| anyhow!("board message counter exhausted; re-handshake"))?;
        let ctr = self.send_ctr;
        let cipher = Aes256Gcm::new_from_slice(&self.send_key[..]).map_err(|e| anyhow!("{e}"))?;
        let mut out = ctr.to_be_bytes().to_vec();
        out.extend_from_slice(pt);
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&Self::nonce(ctr)), &Self::aad(self.send_dir, ctr), &mut out[8..])
            .map_err(|e| anyhow!("{e}"))?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < FRAME_MIN {
            bail!("frame too short");
        }
        let ctr = u64::from_be_bytes(frame[..8].try_into().expect("8 bytes"));
        let split = frame.len() - 16;
        let mut buf = frame[8..split].to_vec();
        let cipher = Aes256Gcm::new_from_slice(&self.recv_key[..]).map_err(|e| anyhow!("{e}"))?;
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(&Self::nonce(ctr)), &Self::aad(self.recv_dir, ctr), &mut buf, Tag::from_slice(&frame[split..]))
            .map_err(|_| anyhow!("authentication failed"))?;
        if ctr <= self.recv_last {
            bail!("replayed or reordered board message (counter {ctr}, last {})", self.recv_last);
        }
        self.recv_last = ctr;
        Ok(buf)
    }
}

pub struct Pending {
    ek: Vec<u8>,
    decap: Decap,
}

pub fn initiate(board: &str, my_sk: &[u8], my_pk: &[u8], peer_pk: &[u8]) -> Result<(Vec<u8>, Pending)> {
    let (dk, ek) = MlKem1024::generate_keypair();
    let ek_bytes = ek.to_bytes().as_slice().to_vec();
    let sig = sign(my_sk, &init_signed(board, my_pk, peer_pk, &ek_bytes))?;
    let mut msg = MAGIC_INIT.to_vec();
    msg.extend_from_slice(&ek_bytes);
    msg.extend_from_slice(&sig);
    let decap: Decap = Box::new(move |ct| {
        let mut s = dk.decapsulate_slice(ct).map_err(|_| anyhow!("invalid KEM ciphertext"))?;
        let out = Zeroizing::new(s.as_slice().to_vec());
        s.as_mut_slice().zeroize();
        Ok(out)
    });
    Ok((msg, Pending { ek: ek_bytes, decap }))
}

pub fn respond(board: &str, my_sk: &[u8], my_pk: &[u8], peer_pk: &[u8], init: &[u8], role: Role) -> Result<(Vec<u8>, Keys)> {
    if init.len() != INIT_LEN || &init[..4] != MAGIC_INIT {
        bail!("not a v2 handshake request ({} bytes)", init.len());
    }
    let (ek, sig) = init[4..].split_at(EK_LEN);
    verify(peer_pk, &init_signed(board, peer_pk, my_pk, ek), sig)?;
    let ek_key = Key::<EncapsulationKey<MlKem1024>>::try_from(ek).map_err(|_| anyhow!("invalid KEM key"))?;
    let ek_obj = EncapsulationKey::<MlKem1024>::new(&ek_key).map_err(|_| anyhow!("invalid KEM key"))?;
    let (ct, mut z) = ek_obj.encapsulate();
    let mut salt = [0u8; SALT_LEN];
    OsRng.try_fill_bytes(&mut salt).map_err(|e| anyhow!("OS RNG failed: {e}"))?;
    let th = transcript(board, peer_pk, my_pk, ek, ct.as_slice(), &salt);
    let keys = Keys::derive(z.as_slice(), &salt, &th, role);
    z.as_mut_slice().zeroize();
    let sig = sign(my_sk, &resp_signed(&th))?;
    let mut msg = MAGIC_RESP.to_vec();
    msg.extend_from_slice(ct.as_slice());
    msg.extend_from_slice(&salt);
    msg.extend_from_slice(&sig);
    Ok((msg, keys))
}

pub fn finish(p: &Pending, board: &str, my_pk: &[u8], peer_pk: &[u8], resp: &[u8], role: Role) -> Result<Keys> {
    if resp.len() != RESP_LEN || &resp[..4] != MAGIC_RESP {
        bail!("not a v2 handshake reply ({} bytes)", resp.len());
    }
    let ct = &resp[4..4 + CT_LEN];
    let salt = &resp[4 + CT_LEN..4 + CT_LEN + SALT_LEN];
    let sig = &resp[4 + CT_LEN + SALT_LEN..];
    let th = transcript(board, my_pk, peer_pk, &p.ek, ct, salt);
    verify(peer_pk, &resp_signed(&th), sig)?;
    let z = (p.decap)(ct)?;
    Ok(Keys::derive(&z, salt, &th, role))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::SigningKey;

    fn ident() -> (Zeroizing<Vec<u8>>, Vec<u8>) {
        let sk = <SigningKey<MlDsa87> as ml_dsa::Generate>::try_generate().unwrap();
        let pk = <SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode().to_vec();
        #[allow(deprecated)]
        let exp = sk.expanded_key().to_expanded();
        (Zeroizing::new(exp.as_slice().to_vec()), pk)
    }

    #[test]
    fn handshake_round_trip_and_messages() {
        let (csk, cpk) = ident();
        let (ask, apk) = ident();
        let (init, pending) = initiate("b1", &ask, &apk, &cpk).unwrap();
        let (resp, mut ck) = respond("b1", &csk, &cpk, &apk, &init, Role::Controller).unwrap();
        let mut ak = finish(&pending, "b1", &apk, &cpk, &resp, Role::Agent).unwrap();
        let f1 = ck.seal(b"cmd1").unwrap();
        let f2 = ck.seal(b"cmd2").unwrap();
        assert_eq!(ak.open(&f1).unwrap(), b"cmd1");
        assert_eq!(ak.open(&f2).unwrap(), b"cmd2");
        assert!(ak.open(&f1).is_err(), "replay must be rejected");
        let s = ak.seal(b"status").unwrap();
        assert!(ak.open(&s).is_err(), "reflection must be rejected");
        assert_eq!(ck.open(&s).unwrap(), b"status");
    }

    #[test]
    fn wrong_keys_and_boards_are_rejected() {
        let (csk, cpk) = ident();
        let (ask, apk) = ident();
        let (esk, epk) = ident();
        let (init, _) = initiate("b1", &ask, &apk, &epk).unwrap();
        assert!(respond("b1", &csk, &cpk, &apk, &init, Role::Controller).is_err());
        let (init, _) = initiate("b1", &esk, &epk, &cpk).unwrap();
        assert!(respond("b1", &csk, &cpk, &apk, &init, Role::Controller).is_err());
        let (init, pending) = initiate("b1", &ask, &apk, &cpk).unwrap();
        assert!(respond("b2", &csk, &cpk, &apk, &init, Role::Controller).is_err());
        let (i2, _) = initiate("b1", &ask, &apk, &epk).unwrap();
        let (resp, _) = respond("b1", &esk, &epk, &apk, &i2, Role::Controller).unwrap();
        assert!(finish(&pending, "b1", &apk, &cpk, &resp, Role::Agent).is_err());
    }
}
