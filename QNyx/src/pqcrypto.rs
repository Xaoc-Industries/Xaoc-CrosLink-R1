use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use ml_dsa::{
    ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa87,
    Signature as MlDsaSignature, SigningKey, VerifyingKey,
};
use ml_kem::{MlKem1024, ml_kem_1024::EncapsulationKey as MlKem1024EncapsulationKey};
use rand::rngs::OsRng;
use rand::TryRngCore;
use rand_cover::rngs::SysRng;
use sha2::{Digest, Sha512};
use sha2::digest::Output;
use sha3::digest::ExtendableOutput;
use sha3::Shake256;
use zeroize::{Zeroize, Zeroizing};

use crate::leases::LeaseStore;

const ML_DSA_87_PUB_SIZE: usize = 2592;
const ML_DSA_87_PRIV_SIZE: usize = 4896;
const ML_DSA_87_SIG_SIZE: usize = 4627;
const ML_KEM_1024_PUB_SIZE: usize = 1568;
const ML_KEM_1024_CT_SIZE: usize = 1568;
const ML_DSA_CTX: &[u8] = b"QNyx/v4/KEX/auth";
const LABEL_TRANSCRIPT: &[u8] = b"QNyx/v4/transcript";
const LABEL_KDF_HANDSHAKE: &[u8] = b"QNyx/v4/kdf/handshake";
const LABEL_KDF_DATA: &[u8] = b"QNyx/v4/kdf/data";
const LABEL_AUTH_CLIENT: &[u8] = b"QNyx/v4/auth/client";
const LABEL_AUTH_SERVER: &[u8] = b"QNyx/v4/auth/server";
const LABEL_DIR_C2S: &[u8] = b"QNyx/v4/dir/c2s";
const LABEL_DIR_S2C: &[u8] = b"QNyx/v4/dir/s2c";
const MAX_KEX_FRAME: usize = 64 * 1024;
const AES_GCM_NONCE_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;
const AES_GCM_OVERHEAD: usize = AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;
const SK_TR_OFFSET: usize = 64;
const META_HDR_LEN: usize = 8 + KEY_ID_LEN;
const REPLY_HDR_LEN: usize = 4;
const KEX_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(60);

pub const KEY_ID_LEN: usize = 16;
pub const KEX_SERVER_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const COVER_PPS_MIN: f64 = 900.0;
pub const COVER_PPS_MAX: f64 = 9000.0;

fn os_unit_f64() -> io::Result<f64> {
    let mut raw = [0u8; 8];
    OsRng.try_fill_bytes(&mut raw).map_err(|_| {
        io::Error::new(io::ErrorKind::Other, "OS RNG failed during cover-rate draw")
    })?;
    let bits = u64::from_le_bytes(raw) >> 11;
    raw.zeroize();
    Ok(bits as f64 * (1.0f64 / (1u64 << 53) as f64))
}

pub fn draw_cover_pps() -> io::Result<f64> {
    debug_assert!(COVER_PPS_MIN > 0.0 && COVER_PPS_MAX > COVER_PPS_MIN);
    let u = os_unit_f64()?;
    let pps = COVER_PPS_MIN * (COVER_PPS_MAX / COVER_PPS_MIN).powf(u);
    if !pps.is_finite() || pps <= 0.0 {
        return Err(io::Error::new(io::ErrorKind::Other, "cover-rate draw produced non-finite value"));
    }
    Ok(pps)
}

struct KexAead {
    cipher: Aes256Gcm,
}

impl KexAead {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(key)
                .expect("AES-256-GCM requires a 32-byte key"),
        }
    }

    fn encode(&self, plaintext: &mut Vec<u8>) -> io::Result<()> {
        let plaintext_len = plaintext.len();
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        OsRng.try_fill_bytes(&mut nonce_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::Other, "OS RNG failed during KEX encryption")
        })?;
        let nonce = Nonce::clone_from_slice(&nonce_bytes);

        plaintext.resize(plaintext_len + AES_GCM_OVERHEAD, 0);
        plaintext.copy_within(0..plaintext_len, AES_GCM_NONCE_LEN);

        let ciphertext_end = AES_GCM_NONCE_LEN + plaintext_len;
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                &nonce,
                b"",
                &mut plaintext[AES_GCM_NONCE_LEN..ciphertext_end],
            )
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "KEX encryption failed"))?;

        plaintext[..AES_GCM_NONCE_LEN].copy_from_slice(&nonce_bytes);
        plaintext[ciphertext_end..ciphertext_end + AES_GCM_TAG_LEN]
            .copy_from_slice(tag.as_slice());
        nonce_bytes.zeroize();
        Ok(())
    }

    fn decode(&self, packet: &mut Vec<u8>) -> io::Result<()> {
        if packet.len() < AES_GCM_OVERHEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted KEX frame is shorter than AES-GCM overhead",
            ));
        }

        let tag_start = packet.len() - AES_GCM_TAG_LEN;
        let plaintext_len = tag_start - AES_GCM_NONCE_LEN;
        let nonce = Nonce::clone_from_slice(&packet[..AES_GCM_NONCE_LEN]);
        let tag = Tag::clone_from_slice(&packet[tag_start..]);

        let result = self.cipher.decrypt_in_place_detached(
            &nonce,
            b"",
            &mut packet[AES_GCM_NONCE_LEN..tag_start],
            &tag,
        );
        if result.is_err() {
            packet[AES_GCM_NONCE_LEN..tag_start].zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "KEX authentication failed",
            ));
        }

        packet.copy_within(AES_GCM_NONCE_LEN..tag_start, 0);
        packet[plaintext_len..].zeroize();
        packet.truncate(plaintext_len);
        Ok(())
    }
}

pub type SecretKeyBytes = Zeroizing<Vec<u8>>;

pub type SessionKey = Zeroizing<[u8; 32]>;

pub struct ClientKexResult {
    pub data_key: SessionKey,
    pub svr_id: u8,
    pub net_id: u8,
}

pub struct ServerKexResult {
    pub peer: String,
    pub data_key: SessionKey,
    pub data_port: u16,
    pub mtu_size: u16,
    pub bucket_active: bool,
    pub key_path: String,
    pub net_id: u8,
    pub init_rekey: u8,
}

pub struct ApprovedKey {
    pub path: String,
    pub pubkey: Vec<u8>,
    pub key_id: [u8; KEY_ID_LEN],
}

fn transcript_hash(ek: &[u8], ct: &[u8], salt: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(LABEL_TRANSCRIPT);
    h.update(ek);
    h.update(ct);
    h.update(salt);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

fn kdm_one_step(raw_shared: &[u8], label: &[u8], salt: &[u8], th: &[u8; 64]) -> SessionKey {
    let mut h = Sha512::new();
    h.update(1u32.to_be_bytes());
    h.update(raw_shared);
    h.update(label);
    h.update(salt);
    h.update(th);
    let mut digest = Zeroizing::new([0u8; 64]);
    h.finalize_into(Output::<Sha512>::from_mut_slice(&mut digest[..]));
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest[..32]);
    key
}

fn derive_keys(raw_shared: &[u8], salt: &[u8], th: &[u8; 64]) -> (SessionKey, SessionKey) {
    (
        kdm_one_step(raw_shared, LABEL_KDF_HANDSHAKE, salt, th),
        kdm_one_step(raw_shared, LABEL_KDF_DATA, salt, th),
    )
}

pub fn derive_dir_key(master: &[u8; 32], client_to_server: bool) -> SessionKey {
    let mut h = Sha512::new();
    h.update(if client_to_server { LABEL_DIR_C2S } else { LABEL_DIR_S2C });
    h.update(master);
    let mut digest = Zeroizing::new([0u8; 64]);
    h.finalize_into(Output::<Sha512>::from_mut_slice(&mut digest[..]));
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest[..32]);
    key
}

fn client_auth_msg(th: &[u8; 64], meta_hdr: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(LABEL_AUTH_CLIENT);
    h.update(th);
    h.update(meta_hdr);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

fn server_auth_msg(th: &[u8; 64], svr_id: u8, net_id: u8) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(LABEL_AUTH_SERVER);
    h.update(th);
    h.update([svr_id, net_id]);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

pub fn key_id_from_pubkey(pubkey: &[u8]) -> [u8; KEY_ID_LEN] {
    use sha3::digest::{Update, XofReader};
    let mut tr = [0u8; 64];
    let mut h = Shake256::default();
    Update::update(&mut h, pubkey);
    let mut reader = h.finalize_xof();
    XofReader::read(&mut reader, &mut tr);
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&tr[..KEY_ID_LEN]);
    id
}

fn key_id_from_private(sk: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&sk[SK_TR_OFFSET..SK_TR_OFFSET + KEY_ID_LEN]);
    id
}

pub fn load_approved_keys(dir: &str) -> Vec<ApprovedKey> {
    let mut out = Vec::with_capacity(16);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(p_str) = path.to_str() else { continue };
            let Ok(bytes) = fs::read(&path) else { continue };
            if bytes.len() != ML_DSA_87_PUB_SIZE {
                continue;
            }
            let key_id = key_id_from_pubkey(&bytes);
            out.push(ApprovedKey { path: p_str.to_string(), pubkey: bytes, key_id });
        }
    }
    out
}

fn recv_exact_by(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake deadline exceeded"));
        }
        stream.set_read_timeout(Some(left))?;
        let r = stream.read(&mut buf[off..])?;
        if r == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Connection closed"));
        }
        off += r;
    }
    Ok(())
}

fn recv_bounded_frame_by(stream: &mut TcpStream, max_len: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    recv_exact_by(stream, &mut len_buf, deadline)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "KEX frame too large"));
    }
    let mut v = vec![0u8; len];
    recv_exact_by(stream, &mut v, deadline)?;
    Ok(v)
}

fn recv_exact_inplace(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0usize;
    let n = buf.len();
    while off < n {
        let r = stream.read(&mut buf[off..])?;
        if r == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Connection closed"));
        }
        off += r;
    }
    Ok(())
}

#[inline(always)]
fn le_u32(x: u32) -> [u8; 4] {
    x.to_le_bytes()
}

fn checked_u32_len(n: usize) -> io::Result<[u8; 4]> {
    let n = u32::try_from(n)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length exceeds u32"))?;
    Ok(n.to_le_bytes())
}

fn recv_bounded_frame(stream: &mut TcpStream, max_len: usize) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    recv_exact_inplace(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "KEX frame exceeds maximum size"));
    }
    let mut frame = vec![0u8; len];
    recv_exact_inplace(stream, &mut frame)?;
    Ok(frame)
}

pub fn ml_dsa_generator() -> io::Result<(SecretKeyBytes, Vec<u8>)> {
    let signing_key = <SigningKey<MlDsa87> as ml_dsa::Generate>::try_generate()
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "OS RNG failed during ML-DSA-87 key generation"))?;

    let public_key = <SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&signing_key)
        .encode()
        .to_vec();

    #[allow(deprecated)]
    let mut expanded_bytes = signing_key.expanded_key().to_expanded();
    let secret_key = Zeroizing::new(expanded_bytes.as_slice().to_vec());
    expanded_bytes.as_mut_slice().zeroize();

    debug_assert_eq!(secret_key.len(), ML_DSA_87_PRIV_SIZE);
    debug_assert_eq!(public_key.len(), ML_DSA_87_PUB_SIZE);
    Ok((secret_key, public_key))
}

pub fn ml_dsa_signer(private_key_bytes: &SecretKeyBytes, msg: &[u8]) -> io::Result<Vec<u8>> {
    if private_key_bytes.len() != ML_DSA_87_PRIV_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid private key size for ML-DSA-87",
        ));
    }

    let mut expanded_bytes = ExpandedSigningKeyBytes::<MlDsa87>::try_from(
        private_key_bytes.as_slice(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid private key size for ML-DSA-87"))?;

    #[allow(deprecated)]
    let signing_key = ExpandedSigningKey::<MlDsa87>::from_expanded(&expanded_bytes);
    expanded_bytes.as_mut_slice().zeroize();

    let signature = signing_key
        .sign_randomized(msg, ML_DSA_CTX, &mut SysRng)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "ML-DSA-87 signing failed"))?
        .encode()
        .to_vec();

    debug_assert_eq!(signature.len(), ML_DSA_87_SIG_SIZE);
    Ok(signature)
}

fn ml_dsa_verify(pubkey: &[u8], data_sig: &[u8], msg: &[u8]) -> io::Result<bool> {
    if pubkey.len() != ML_DSA_87_PUB_SIZE || data_sig.len() != ML_DSA_87_SIG_SIZE {
        return Ok(false);
    }

    let encoded_pubkey = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(pubkey)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-87 public key encoding"))?;
    let verifying_key = VerifyingKey::<MlDsa87>::decode(&encoded_pubkey);

    let signature = match MlDsaSignature::<MlDsa87>::try_from(data_sig) {
        Ok(signature) => signature,
        Err(_) => return Ok(false),
    };

    Ok(verifying_key.verify_with_context(msg, ML_DSA_CTX, &signature))
}

pub fn ml_dsa_checker(
    approved: &[ApprovedKey],
    key_id: &[u8; KEY_ID_LEN],
    data_sig: &[u8],
    msg: &[u8],
) -> Option<String> {
    if data_sig.len() != ML_DSA_87_SIG_SIZE {
        return None;
    }
    let candidate = approved.iter().find(|k| &k.key_id == key_id)?;
    match ml_dsa_verify(&candidate.pubkey, data_sig, msg) {
        Ok(true) => Some(candidate.path.clone()),
        _ => None,
    }
}

const KEX_CONNECT_ATTEMPTS: u32 = 10;

#[cfg(target_os = "android")]
fn kex_connect_loop(peer_ip: &str, key_port: u16) -> io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    use std::os::fd::AsRawFd;

    let addr = format!("{}:{}", peer_ip, key_port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(
            io::ErrorKind::AddrNotAvailable, "KEX address did not resolve"))?;

    let mut attempt: u32 = 0;
    loop {
        if crate::android_jni::should_stop() {
            return Err(io::Error::new(io::ErrorKind::Interrupted,
                "KEX aborted: disconnect requested"));
        }

        let attempt_result = (|| -> io::Result<TcpStream> {
            let sock = socket2::Socket::new(
                socket2::Domain::for_address(addr),
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;

            if !crate::android_jni::protect_fd(sock.as_raw_fd()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                    "VpnService.protect() rejected KEX socket"));
            }

            sock.connect_timeout(&addr.into(), Duration::from_secs(10))?;
            Ok(sock.into())
        })();

        match attempt_result {
            Ok(c) => return Ok(c),
            Err(e) => {
                attempt += 1;
                if attempt >= KEX_CONNECT_ATTEMPTS {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
fn kex_connect_loop(peer_ip: &str, key_port: u16) -> io::Result<TcpStream> {
    let addr = format!("{}:{}", peer_ip, key_port);
    let mut attempt: u32 = 0;
    loop {
        match TcpStream::connect(&addr) {
            Ok(c) => return Ok(c),
            Err(e) => {
                attempt += 1;
                if attempt >= KEX_CONNECT_ATTEMPTS {
                    return Err(e);
                }
                print!(".");
                let _ = io::stdout().flush();
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

pub fn ml_kem_client(
    peer_ip: &str,
    key_port: u16,
    data_port: u16,
    mtu_size: u16,
    private_key: &SecretKeyBytes,
    server_pub: &[u8],
    bucket_active: bool,
    init_rekey: u8,
) -> io::Result<ClientKexResult> {
    if private_key.len() != ML_DSA_87_PRIV_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "supplied client private key size mismatch"));
    }
    if server_pub.len() != ML_DSA_87_PUB_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "supplied server public key size mismatch"));
    }

    let mtu_size = mtu_size.clamp(600, 1410);
    let mut conn = kex_connect_loop(peer_ip, key_port)?;
    conn.set_read_timeout(Some(KEX_CLIENT_IO_TIMEOUT))?;
    conn.set_write_timeout(Some(KEX_CLIENT_IO_TIMEOUT))?;

    let (kem_secret, kem_public) =
        <MlKem1024 as ml_kem::kem::Kem>::generate_keypair();
    let kem_public = ml_kem::KeyExport::to_bytes(&kem_public);
    debug_assert_eq!(kem_public.len(), ML_KEM_1024_PUB_SIZE);

    conn.write_all(&le_u32(ML_KEM_1024_PUB_SIZE as u32))?;
    conn.write_all(kem_public.as_slice())?;

    let mut len_buf = [0u8; 4];
    recv_exact_inplace(&mut conn, &mut len_buf)?;
    let ct_len = u32::from_le_bytes(len_buf) as usize;
    if ct_len != ML_KEM_1024_CT_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 ciphertext length"));
    }

    let mut ct = vec![0u8; ML_KEM_1024_CT_SIZE];
    recv_exact_inplace(&mut conn, &mut ct)?;

    let mut raw_shared = ml_kem::kem::Decapsulate::decapsulate_slice(&kem_secret, &ct)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-1024 decapsulation failed"))?;
    drop(kem_secret);

    let mut salt = [0u8; 16];
    OsRng.try_fill_bytes(&mut salt).map_err(|_| {
        io::Error::new(io::ErrorKind::Other, "OS RNG failed during KEX salt generation")
    })?;

    let th = transcript_hash(kem_public.as_slice(), &ct, &salt);
    let (handshake_key, data_key) = derive_keys(raw_shared.as_slice(), &salt, &th);
    raw_shared.as_mut_slice().zeroize();

    let sig_len = ML_DSA_87_SIG_SIZE as u16;
    let key_id = key_id_from_private(private_key);

    let mut meta_hdr = [0u8; META_HDR_LEN];
    meta_hdr[0] = init_rekey;
    meta_hdr[1] = bucket_active as u8;
    meta_hdr[2..4].copy_from_slice(&data_port.to_le_bytes());
    meta_hdr[4..6].copy_from_slice(&mtu_size.to_le_bytes());
    meta_hdr[6..6 + KEY_ID_LEN].copy_from_slice(&key_id);
    meta_hdr[6 + KEY_ID_LEN..META_HDR_LEN].copy_from_slice(&sig_len.to_le_bytes());

    let auth_msg = client_auth_msg(&th, &meta_hdr);
    let data_key_sig = ml_dsa_signer(private_key, &auth_msg)?;
    if data_key_sig.len() != ML_DSA_87_SIG_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected signature size"));
    }

    let mut meta_bytes = Vec::with_capacity(META_HDR_LEN + data_key_sig.len());
    meta_bytes.extend_from_slice(&meta_hdr);
    meta_bytes.extend_from_slice(&data_key_sig);

    let aead_state = KexAead::new(&handshake_key);
    drop(handshake_key);

    aead_state.encode(&mut meta_bytes)?;

    if meta_bytes.len() > MAX_KEX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "encrypted client KEX frame too large"));
    }

    conn.write_all(&salt)?;
    conn.write_all(&checked_u32_len(meta_bytes.len())?)?;
    conn.write_all(&meta_bytes)?;

    let mut ct_reply = recv_bounded_frame(&mut conn, MAX_KEX_FRAME)?;
    aead_state.decode(&mut ct_reply)?;

    if ct_reply.len() < REPLY_HDR_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "decrypted server response header missing"));
    }

    let reply_sig_len = u16::from_le_bytes([ct_reply[0], ct_reply[1]]) as usize;
    if reply_sig_len != ML_DSA_87_SIG_SIZE || ct_reply.len() < REPLY_HDR_LEN + reply_sig_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "decrypted server response truncated"));
    }

    let svr_id = ct_reply[2];
    let net_id = ct_reply[3];
    let reply_sig = &ct_reply[REPLY_HDR_LEN..REPLY_HDR_LEN + reply_sig_len];

    let expect = server_auth_msg(&th, svr_id, net_id);
    if !ml_dsa_verify(server_pub, reply_sig, &expect)? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "server signature invalid"));
    }

    Ok(ClientKexResult { data_key, svr_id, net_id })
}

pub fn ml_kem_server(
    mut conn: TcpStream,
    peer_ip: String,
    svr_id: u8,
    approved: &[ApprovedKey],
    server_key: &SecretKeyBytes,
    leases: &Mutex<LeaseStore>,
) -> io::Result<Option<ServerKexResult>> {
    if server_key.len() != ML_DSA_87_PRIV_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "supplied server private key size mismatch"));
    }

    conn.set_read_timeout(Some(KEX_SERVER_IO_TIMEOUT))?;
    conn.set_write_timeout(Some(KEX_SERVER_IO_TIMEOUT))?;
    let deadline = Instant::now() + KEX_SERVER_IO_TIMEOUT;

    let mut len_buf = [0u8; 4];
    recv_exact_by(&mut conn, &mut len_buf, deadline)?;
    let pk_len = u32::from_le_bytes(len_buf) as usize;
    if pk_len != ML_KEM_1024_PUB_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key length"));
    }

    let mut client_pk_bytes = vec![0u8; ML_KEM_1024_PUB_SIZE];
    recv_exact_by(&mut conn, &mut client_pk_bytes, deadline)?;

    let client_pk = <MlKem1024EncapsulationKey as ml_kem::TryKeyInit>::new_from_slice(
        &client_pk_bytes,
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key encoding"))?;
    let (ct, mut raw_shared) = ml_kem::kem::Encapsulate::encapsulate(&client_pk);
    debug_assert_eq!(ct.len(), ML_KEM_1024_CT_SIZE);

    conn.write_all(&le_u32(ML_KEM_1024_CT_SIZE as u32))?;
    conn.write_all(ct.as_slice())?;

    let mut salt = [0u8; 16];
    recv_exact_by(&mut conn, &mut salt, deadline)?;

    let mut ct_meta = recv_bounded_frame_by(&mut conn, MAX_KEX_FRAME, deadline)?;

    let th = transcript_hash(&client_pk_bytes, ct.as_slice(), &salt);
    let (handshake_key, data_key) = derive_keys(raw_shared.as_slice(), &salt, &th);
    raw_shared.as_mut_slice().zeroize();

    let aead_state = KexAead::new(&handshake_key);
    drop(handshake_key);

    aead_state.decode(&mut ct_meta)?;

    if ct_meta.len() < META_HDR_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "decrypted frame headers truncated"));
    }

    let init_rekey = ct_meta[0];
    let bucket_active = ct_meta[1] != 0;
    let data_port = u16::from_le_bytes([ct_meta[2], ct_meta[3]]);
    let mtu_size = u16::from_le_bytes([ct_meta[4], ct_meta[5]]).clamp(600,1410);
    let mut key_id = [0u8; KEY_ID_LEN];
    key_id.copy_from_slice(&ct_meta[6..6 + KEY_ID_LEN]);
    let data_key_sig_len =
        u16::from_le_bytes([ct_meta[6 + KEY_ID_LEN], ct_meta[7 + KEY_ID_LEN]]) as usize;

    if init_rekey > 1 {
        return Ok(None);
    }

    if data_key_sig_len != ML_DSA_87_SIG_SIZE || ct_meta.len() < META_HDR_LEN + data_key_sig_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "decrypted signature section invalid"));
    }

    let auth_msg = client_auth_msg(&th, &ct_meta[..META_HDR_LEN]);
    let data_key_sig = &ct_meta[META_HDR_LEN..META_HDR_LEN + data_key_sig_len];

    let Some(validated_pubkey_path) = ml_dsa_checker(approved, &key_id, data_key_sig, &auth_msg) else {
        return Ok(None);
    };

    let net_id = leases
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_assign(&validated_pubkey_path)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "net_id pool exhausted (254 in use)"))?;

    let reply_msg = server_auth_msg(&th, svr_id, net_id);
    let reply_sig = ml_dsa_signer(server_key, &reply_msg)?;

    let reply_sig_len = u16::try_from(reply_sig.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply signature too large"))?;
    let mut reply_bytes = Vec::with_capacity(REPLY_HDR_LEN + reply_sig.len());
    reply_bytes.extend_from_slice(&reply_sig_len.to_le_bytes());
    reply_bytes.push(svr_id);
    reply_bytes.push(net_id);
    reply_bytes.extend_from_slice(&reply_sig);

    aead_state.encode(&mut reply_bytes)?;

    if reply_bytes.len() > MAX_KEX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "encrypted server KEX frame too large"));
    }

    conn.write_all(&checked_u32_len(reply_bytes.len())?)?;
    conn.write_all(&reply_bytes)?;

    Ok(Some(ServerKexResult {
        peer: peer_ip,
        data_key,
        data_port,
        mtu_size,
        bucket_active,
        key_path: validated_pubkey_path,
        net_id,
        init_rekey,
    }))
}