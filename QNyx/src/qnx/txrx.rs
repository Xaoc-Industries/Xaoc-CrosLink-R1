use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use rand::rngs::OsRng;
use rand::{RngCore, SeedableRng, TryRngCore};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha512};
use std::os::unix::io::{RawFd, AsRawFd};
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::net::UdpSocket;
use std::collections::BTreeMap;
use libc::{iovec, c_void, fcntl, F_SETFL, O_NONBLOCK, setsockopt, SOL_SOCKET, SO_SNDBUF, SO_RCVBUF, poll, pollfd, POLLIN, POLLOUT};
use std::time::{Instant, Duration};
use std::thread;
use std::mem;
use crossbeam::channel::{bounded, Receiver, Sender};
use zeroize::Zeroizing;
use crate::log_message;
use crate::keystate::KeyState;
use crate::pqcrypto::derive_dir_key;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = NONCE_LEN + TAG_LEN;
const PLAIN_BUF_SIZE: usize = 1500;
const WIRE_BUF_SIZE: usize = PLAIN_BUF_SIZE + OVERHEAD;
const HDR_SIZE: usize = 11;
const TX_PAYLOAD_OFF: usize = NONCE_LEN + HDR_SIZE;
#[path = "../txrx_offload.rs"]
mod offload;
pub(crate) fn padding_plain_len(bucket_size: u16) -> usize {
    if bucket_size == 0 { 0 } else {
        (bucket_size as usize).min(HDR_SIZE + offload::MAX_CHUNK) + offload::META_LEN
    }
}

const REPLAY_WINDOW: usize = 16384;
const SEND_BATCH_MAX: usize = 128;
const RECV_BATCH_MAX: usize = 128;
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const REKEY_TAG_LEN: usize = 64;
const CHAN_DEPTH: usize = 2048;
const REORDER_CAP: usize = 8192;
const IDLE_POLL_MS: libc::c_int = 100;
const POOL_CAP: usize = CHAN_DEPTH + SEND_BATCH_MAX + 128;
pub(crate) const TX_SOFT_LIMIT: u64 = 1 << 23;
pub(crate) const TX_HARD_LIMIT: u64 = 1 << 24;
pub(crate) const RX_HARD_LIMIT: u64 = TX_HARD_LIMIT;
pub(crate) const TX_REKEY_REPEAT: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Budget {
    Send,
    SendAndRequestRekey,
    Close,
}

pub(crate) struct TxBudget {
    epoch: u64,
    start_seq: u64,
    next_request: u64,
}

impl TxBudget {
    pub(crate) fn new(epoch: u64) -> Self {
        Self { epoch, start_seq: 0, next_request: TX_SOFT_LIMIT }
    }

    pub(crate) fn on_frame(&mut self, epoch: u64, seq: u64) -> (bool, Budget) {
        let switched = epoch != self.epoch;
        if switched {
            self.epoch = epoch;
            self.start_seq = seq;
            self.next_request = TX_SOFT_LIMIT;
        }
        let used = seq.wrapping_sub(self.start_seq);
        if used >= TX_HARD_LIMIT {
            return (switched, Budget::Close);
        }
        if used >= self.next_request {
            self.next_request = used.saturating_add(TX_REKEY_REPEAT);
            return (switched, Budget::SendAndRequestRekey);
        }
        (switched, Budget::Send)
    }
}

pub(crate) struct ReplayWindow {
    bits: Vec<u64>,
    max_seen: u64,
}

impl ReplayWindow {
    pub(crate) fn new() -> Self {
        Self { bits: vec![0u64; REPLAY_WINDOW / 64], max_seen: 0 }
    }

    pub(crate) fn accept(&mut self, seq: u64) -> bool {
        let replay_bits = &mut self.bits;
        if seq > self.max_seen {
            let shift = (seq - self.max_seen) as usize;
            if shift >= REPLAY_WINDOW {
                for s in replay_bits.iter_mut() { *s = 0; }
            } else {
                let words = shift / 64;
                let bits  = shift % 64;
                if words >= replay_bits.len() {
                    for s in replay_bits.iter_mut() { *s = 0; }
                } else {
                    if words > 0 {
                        replay_bits.rotate_right(words);
                        for w in 0..words { replay_bits[w] = 0; }
                    }
                    if bits > 0 {
                        let mut carry = 0u64;
                        for s in replay_bits.iter_mut() {
                            let nc = *s >> (64 - bits);
                            *s = (*s << bits) | carry;
                            carry = nc;
                        }
                    }
                }
            }
            self.max_seen = seq;
            replay_bits[0] |= 1;
            true
        } else {
            let delta = (self.max_seen - seq) as usize;
            if delta >= REPLAY_WINDOW {
                return false;
            }
            let wi = delta / 64;
            let bi = delta % 64;
            if (replay_bits[wi] & (1 << bi)) != 0 {
                return false;
            }
            replay_bits[wi] |= 1 << bi;
            true
        }
    }
}
const AAD_QUANTUM_SECS: u64 = 100;
static CURRENT_QUANTUM: AtomicU64 = AtomicU64::new(0);
static QUANTUM_TICKER: Once = Once::new();

#[inline]
fn raw_quantum_now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        / AAD_QUANTUM_SECS
}

fn start_quantum_ticker() {
    QUANTUM_TICKER.call_once(|| {
        CURRENT_QUANTUM.store(raw_quantum_now(), Ordering::Relaxed);
        thread::Builder::new()
            .name("qnyx-quantum".into())
            .spawn(|| loop {
                thread::sleep(Duration::from_secs(1));
                CURRENT_QUANTUM.store(raw_quantum_now(), Ordering::Relaxed);
            })
            .ok();
    });
}

#[inline]
fn current_time_quantum() -> u64 {
    CURRENT_QUANTUM.load(Ordering::Relaxed)
}

#[inline]
fn quantum_aad(quantum: u64) -> [u8; 8] {
    quantum.to_le_bytes()
}

fn wait_fd(fd: RawFd, events: libc::c_short, timeout_ms: libc::c_int) -> bool {
    let mut pfd = pollfd { fd, events, revents: 0 };
    let res = unsafe { poll(&mut pfd as *mut pollfd, 1, timeout_ms) };
    res > 0
}

pub enum ExitCode {
    Teardown,
}

pub enum TxPayload {
    Heartbeat,
}


struct PacketData {
    inline: [u8; WIRE_BUF_SIZE],
}
impl std::ops::Deref for PacketData {
    type Target = [u8];
    #[inline(always)]
    fn deref(&self) -> &[u8] { &self.inline }
}
impl std::ops::DerefMut for PacketData {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [u8] { &mut self.inline }
}

struct PacketBuf {
    data: PacketData,
    plain_len: usize,
    wire_len: usize,
    payload_len: usize,
    seq: u64,
    ticket: u64,
    epoch: u64,
    ok: bool,
}

fn new_buf() -> Box<PacketBuf> {
    Box::new(PacketBuf {
        data: PacketData { inline: [0u8; WIRE_BUF_SIZE] },
        plain_len: 0,
        wire_len: 0,
        payload_len: 0,
        seq: 0,
        ticket: 0,
        epoch: 0,
        ok: false,
    })
}

#[derive(Clone)]
struct BufPool {
    give: Sender<Box<PacketBuf>>,
    take: Receiver<Box<PacketBuf>>,
}

impl BufPool {
    fn new(cap: usize) -> Self {
        let (give, take) = bounded(cap);
        for _ in 0..cap {
            let _ = give.try_send(new_buf());
        }
        BufPool { give, take }
    }

    #[inline]
    fn acquire(&self) -> Box<PacketBuf> {
        self.take.try_recv().unwrap_or_else(|_| new_buf())
    }

    #[inline]
    fn release(&self, buf: Box<PacketBuf>) {
        let _ = self.give.try_send(buf);
    }
}

struct TxAead {
    cipher: Aes256Gcm,
    rng: ChaCha20Rng,
    until: Instant,
}

impl TxAead {
    fn new(key: &[u8; 32], until: Instant) -> Option<Self> {
        let cipher = Aes256Gcm::new_from_slice(key).ok()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut seed[..]).ok()?;
        let rng = ChaCha20Rng::from_seed(*seed);
        Some(Self { cipher, rng, until })
    }

    fn for_epoch(keys: &KeyState, epoch: u64, is_client: bool) -> Option<Self> {
        let (master, until) = keys.key_for_epoch_at(epoch, Instant::now())?;
        let dir = derive_dir_key(&master, is_client);
        Self::new(&dir, until)
    }

    #[inline]
    fn seal_in_place(&mut self, buf: &mut PacketBuf, pad_target: usize) -> bool {
        if Instant::now() >= self.until {
            return false;
        }
        let plain_len = buf.plain_len;
        let padded = plain_len.max(pad_target);
        if padded > PLAIN_BUF_SIZE {
            return false;
        }

        if padded > plain_len {
            buf.data.inline[NONCE_LEN + plain_len..NONCE_LEN + padded].fill(0);
        }
        self.rng.fill_bytes(&mut buf.data.inline[..NONCE_LEN]);
        let nonce = Nonce::clone_from_slice(&buf.data.inline[..NONCE_LEN]);
        let aad = quantum_aad(current_time_quantum());
        let ct_end = NONCE_LEN + padded;
        let tag = match self.cipher.encrypt_in_place_detached(
            &nonce,
            &aad,
            &mut buf.data.inline[NONCE_LEN..ct_end],
        ) {
            Ok(t) => t,
            Err(_) => return false,
        };
        buf.data.inline[ct_end..ct_end + TAG_LEN].copy_from_slice(tag.as_slice());
        buf.wire_len = ct_end + TAG_LEN;
        true
    }
}

#[inline]
fn try_open(
    state: &Aes256Gcm,
    data: &mut [u8],
    wire_len: usize,
    aad: &[u8],
) -> Option<usize> {
    if wire_len < OVERHEAD || wire_len > WIRE_BUF_SIZE || wire_len > data.len() {
        return None;
    }
    let tag_start = wire_len - TAG_LEN;
    let plaintext_len = tag_start.checked_sub(NONCE_LEN)?;
    if plaintext_len > PLAIN_BUF_SIZE {
        return None;
    }
    let nonce = Nonce::clone_from_slice(&data[..NONCE_LEN]);
    let tag = Tag::clone_from_slice(&data[tag_start..wire_len]);
    state
        .decrypt_in_place_detached(&nonce, aad, &mut data[NONCE_LEN..tag_start], &tag)
        .ok()?;
    Some(plaintext_len)
}

#[inline]
fn open_window(
    state: &Aes256Gcm,
    data: &mut [u8],
    wire_len: usize,
    now_q: u64,
) -> Option<usize> {
    for q in [now_q, now_q.wrapping_sub(1), now_q.wrapping_add(1)] {
        if let Some(pl) = try_open(state, data, wire_len, &quantum_aad(q)) {
            return Some(pl);
        }
    }
    None
}

pub fn tx(
    tun: RawFd,
    sock: Arc<UdpSocket>,
    keys: Arc<KeyState>,
    shutdown: Arc<AtomicBool>,
    hb_rx: Receiver<TxPayload>,
    bucket_size: u16,
    is_client: bool,
    disconnect_tx: Sender<()>,
) -> ExitCode {
    start_quantum_ticker();
    let sock_fd = sock.as_raw_fd();

    let got = set_sock_buf(sock_fd, SO_SNDBUF, 16_777_216);
    log_message(&format!("[+] QNX transport: per-datagram send(); no sendmmsg, no UDP GSO. SO_SNDBUF wanted 16 MiB, accepted {} B, reads back {} B", got, sockopt_int(sock_fd, SO_SNDBUF)));
    spawn_stats_reporter(shutdown.clone());
    unsafe {
        let flags = fcntl(sock_fd, libc::F_GETFL, 0);
        fcntl(sock_fd, F_SETFL, flags | O_NONBLOCK);
    }

    let pad_target = padding_plain_len(bucket_size);
    let pool = BufPool::new(POOL_CAP);
    let mut tun_reader = match offload::Reader::new(tun, pool.clone(), bucket_size) {
        Ok(reader) => reader,
        Err(e) => {
            log_message(&format!("[!] TX TUN offload setup failed: {}", e));
            let _ = disconnect_tx.try_send(());
            return ExitCode::Teardown;
        }
    };


    let num_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    log_message(&format!("[+] TX: {} crypto worker thread(s)", num_cores));
    let (worker_tx, worker_rx): (Sender<Box<PacketBuf>>, Receiver<Box<PacketBuf>>) = bounded(CHAN_DEPTH);
    let (commit_tx, commit_rx): (Sender<Box<PacketBuf>>, Receiver<Box<PacketBuf>>) = bounded(CHAN_DEPTH);

    for _ in 0..num_cores {
        let rx = worker_rx.clone();
        let tx = commit_tx.clone();
        let worker_keys = keys.clone();
        thread::spawn(move || {
            let mut cached_epoch: Option<u64> = None;
            let mut aead_state: Option<TxAead> = None;

            while let Ok(mut buf) = rx.recv() {
                if cached_epoch != Some(buf.epoch) {
                    aead_state = TxAead::for_epoch(&worker_keys, buf.epoch, is_client);
                    cached_epoch = Some(buf.epoch);
                }

                let ok = aead_state
                    .as_mut()
                    .map(|state| state.seal_in_place(&mut buf, pad_target))
                    .unwrap_or(false);
                if !ok {
                    buf.wire_len = 0;
                }
                if tx.send(buf).is_err() {
                    break;
                }
            }
        });
    }
    drop(commit_tx);

    let commit_pool = pool.clone();
    thread::spawn(move || {
        let mut pending: BTreeMap<u64, Box<PacketBuf>> = BTreeMap::new();
        let mut next_seq: u64 = 0;
        let mut batch: Vec<Box<PacketBuf>> = Vec::with_capacity(SEND_BATCH_MAX);
        const TX_REORDER_CAP: usize = CHAN_DEPTH * 2;

        while let Ok(buf) = commit_rx.recv() {
            pending.insert(buf.seq, buf);
            let mut drained = 0usize;
            while drained < CHAN_DEPTH {
                match commit_rx.try_recv() {
                    Ok(more) => { pending.insert(more.seq, more); drained += 1; }
                    Err(_) => break,
                }
            }
            if pending.len() > TX_REORDER_CAP {
                if let Some((&lowest, _)) = pending.iter().next() {
                    if lowest > next_seq {
                        log_message(&format!(
                            "[!] TX commit gap: skipping unproduced seq {}..{}",
                            next_seq, lowest
                        ));
                        next_seq = lowest;
                    }
                }
            }

            while let Some(b) = pending.remove(&next_seq) {
                next_seq = next_seq.wrapping_add(1);
                if b.wire_len == 0 {
                    commit_pool.release(b);
                    continue;
                }
                batch.push(b);
                if batch.len() >= SEND_BATCH_MAX {
                    flush_tx_batch(sock_fd, &mut batch, &commit_pool);
                }
            }
            if !batch.is_empty() {
                flush_tx_batch(sock_fd, &mut batch, &commit_pool);
            }
        }
    });

    let worker_tx_hb = worker_tx.clone();
    let seq_counter = Arc::new(AtomicU64::new(0));
    let seq_counter_hb = seq_counter.clone();
    let hb_keys = keys.clone();
    let hb_pool = pool.clone();
    thread::spawn(move || {
        while let Ok(msg) = hb_rx.recv() {
            match msg {
                TxPayload::Heartbeat => {
                    let seq = seq_counter_hb.fetch_add(1, Ordering::Relaxed);
                    let mut buf = hb_pool.acquire();
                    buf.data[NONCE_LEN] = 1u8;
                    buf.data[NONCE_LEN + 1..NONCE_LEN + 9].copy_from_slice(&seq.to_le_bytes());
                    buf.data[NONCE_LEN + 9..NONCE_LEN + 11].copy_from_slice(&0u16.to_le_bytes());
                    buf.plain_len = HDR_SIZE;
                    buf.seq = seq;
                    buf.epoch = hb_keys.tx_epoch();
                    if worker_tx_hb.send(buf).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut budget = TxBudget::new(keys.tx_epoch());

    loop {
        if shutdown.load(Ordering::Relaxed) {
            return ExitCode::Teardown;
        }

        let mut buf = match tun_reader.read_frame() {
            Ok(buf) => buf,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::Interrupted {
                    wait_fd(tun, POLLIN, IDLE_POLL_MS);
                    continue;
                }
                if err.kind() == std::io::ErrorKind::InvalidData {
                    continue;
                }
                let _ = disconnect_tx.try_send(());
                return ExitCode::Teardown;
            }
        };
        let payload_len = buf.payload_len;
        let current_seq = seq_counter.fetch_add(1, Ordering::Relaxed);

        buf.data[NONCE_LEN + 1..NONCE_LEN + 9].copy_from_slice(&current_seq.to_le_bytes());
        buf.data[NONCE_LEN + 9..NONCE_LEN + 11].copy_from_slice(&(payload_len as u16).to_le_bytes());

        let ep = keys.tx_epoch();
        let (switched, action) = budget.on_frame(ep, current_seq);
        if switched {
            log_message("[+] TX switched to new session key epoch");
        }
        match action {
            Budget::Send => {}
            Budget::SendAndRequestRekey => {
                log_message("[*] TX per-epoch frame budget (2^23) reached; requesting rekey");
                keys.request_rekey();
            }
            Budget::Close => {
                log_message("[!] TX per-epoch frame limit (2^24) reached without a new key; closing link");
                shutdown.store(true, Ordering::SeqCst);
                let _ = disconnect_tx.try_send(());
                return ExitCode::Teardown;
            }
        }

        buf.plain_len = HDR_SIZE + payload_len;
        buf.seq = current_seq;
        buf.epoch = ep;

        if worker_tx.send(buf).is_err() {
            return ExitCode::Teardown;
        }
    }
}


fn set_sock_buf(fd: RawFd, opt: libc::c_int, mut want: libc::c_int) -> libc::c_int {
    while want >= 262_144 {
        let rc = unsafe {
            setsockopt(fd, SOL_SOCKET, opt, &want as *const _ as *const c_void,
                       std::mem::size_of::<libc::c_int>() as u32)
        };
        if rc == 0 { return want; }
        want /= 2;
    }
    0 
}

fn sockopt_int(fd: RawFd, opt: libc::c_int) -> libc::c_int {
    let mut v: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    unsafe { libc::getsockopt(fd, SOL_SOCKET, opt, &mut v as *mut _ as *mut c_void, &mut len); }
    v
}


use std::sync::atomic::AtomicU64 as Ctr;
static SENT_PKTS: Ctr = Ctr::new(0);
static SENT_BYTES: Ctr = Ctr::new(0);
static SEND_WAITS: Ctr = Ctr::new(0);
static SEND_ERRS: Ctr = Ctr::new(0);
static RECV_PKTS: Ctr = Ctr::new(0);
static RECV_BYTES: Ctr = Ctr::new(0);
static RECV_BAD: Ctr = Ctr::new(0);

fn spawn_stats_reporter(shutdown: Arc<AtomicBool>) {
    if std::env::var_os("QNYX_QNX_STATS").is_none() { return; }
    thread::spawn(move || {
        log_message("[+] QNX transport stats enabled (QNYX_QNX_STATS): one line per 5 s of activity");
        let mut last = [0u64; 7];
        loop {
            for _ in 0..50 {
                if shutdown.load(Ordering::Relaxed) { return; }
                thread::sleep(Duration::from_millis(100));
            }
            let now = [
                SENT_PKTS.load(Ordering::Relaxed), SENT_BYTES.load(Ordering::Relaxed),
                SEND_WAITS.load(Ordering::Relaxed), SEND_ERRS.load(Ordering::Relaxed),
                RECV_PKTS.load(Ordering::Relaxed), RECV_BYTES.load(Ordering::Relaxed),
                RECV_BAD.load(Ordering::Relaxed),
            ];
            let mut d = [0u64; 7];
            for i in 0..7 { d[i] = now[i].wrapping_sub(last[i]); }
            last = now;
            if d.iter().any(|&x| x != 0) {
                log_message(&format!(
                    "[stats/5s] tx {} pkts {} Mbit/s, send-waits {}, send-errors {} | rx {} pkts {} Mbit/s, rejected {}",
                    d[0], d[1] * 8 / 5 / 1_000_000, d[2], d[3], d[4], d[5] * 8 / 5 / 1_000_000, d[6]));
            }
        }
    });
}

static SEND_ERR_LOGGED: AtomicBool = AtomicBool::new(false);



fn send_datagram(fd: RawFd, bytes: &[u8]) {
    loop {
        let n = unsafe { libc::send(fd, bytes.as_ptr() as *const c_void, bytes.len(), 0) };
        if n >= 0 {
            SENT_PKTS.fetch_add(1, Ordering::Relaxed);
            SENT_BYTES.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            return;
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => { SEND_WAITS.fetch_add(1, Ordering::Relaxed); wait_fd(fd, POLLOUT, IDLE_POLL_MS); continue; }
            _ => {
                SEND_ERRS.fetch_add(1, Ordering::Relaxed);
                if !SEND_ERR_LOGGED.swap(true, Ordering::Relaxed) {
                    log_message(&format!("[i] UDP send error (datagram dropped): {}", e));
                }
                return;
            }
        }
    }
}

fn flush_tx_batch(
    sock_fd: RawFd,
    batch: &mut Vec<Box<PacketBuf>>,
    pool: &BufPool,
) {
    for b in batch.drain(..) {
        send_datagram(sock_fd, &b.data.inline[..b.wire_len]);
        pool.release(b);
    }
}

pub fn rx(
    tun: RawFd,
    sock: Arc<UdpSocket>,
    keys: Arc<KeyState>,
    shutdown: Arc<AtomicBool>,
    disconnect_tx: Sender<()>,
    rekey_tx: Option<Sender<()>>,
    bucket_size: u16,
    is_client: bool,
) -> ExitCode {
    start_quantum_ticker();
    let sock_fd = sock.as_raw_fd();
    let got = set_sock_buf(sock_fd, SO_RCVBUF, 67_108_864);
    log_message(&format!("[+] QNX transport: per-datagram recvmsg(); no recvmmsg, no UDP GRO. SO_RCVBUF wanted 64 MiB, accepted {} B, reads back {} B", got, sockopt_int(sock_fd, SO_RCVBUF)));
    unsafe {
        let flags = fcntl(sock_fd, libc::F_GETFL, 0);
        fcntl(sock_fd, F_SETFL, flags | O_NONBLOCK);
    }

    let _ = bucket_size;

    let recv_c2s = !is_client;

    let pool = BufPool::new(POOL_CAP);
    let tun_device = match crate::tun::vnet::Device::inspect(tun) {
        Ok(device) => device,
        Err(e) => {
            log_message(&format!("[!] RX TUN offload setup failed: {}", e));
            let _ = disconnect_tx.try_send(());
            return ExitCode::Teardown;
        }
    };


    let num_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    log_message(&format!("[+] RX: {} crypto worker thread(s)", num_cores));
    let (worker_tx, worker_rx): (Sender<Box<PacketBuf>>, Receiver<Box<PacketBuf>>) = bounded(CHAN_DEPTH);
    let (commit_tx, commit_rx): (Sender<Box<PacketBuf>>, Receiver<Box<PacketBuf>>) = bounded(CHAN_DEPTH);

    for _ in 0..num_cores {
        let rx = worker_rx.clone();
        let tx = commit_tx.clone();
        let worker_keys = keys.clone();
        let worker_shutdown = shutdown.clone();
        let worker_disconnect = disconnect_tx.clone();
        thread::spawn(move || {
            let mut cached_epoch: Option<u64> = None;
            let mut confirmed_epoch: Option<u64> = None;
            let mut cur_state: Option<(Aes256Gcm, Instant)> = None;
            let mut prev_state: Option<(Aes256Gcm, Instant)> = None;

            while let Ok(mut buf) = rx.recv() {
                let ep = worker_keys.epoch();
                if cached_epoch != Some(ep) {
                    let (cur, prev) = worker_keys.usable_keys();
                    cur_state = cur.and_then(|(k, until)| {
                        let cur_dir = derive_dir_key(&k, recv_c2s);
                        Aes256Gcm::new_from_slice(&cur_dir[..]).ok().map(|s| (s, until))
                    });
                    prev_state = prev.and_then(|(k, until)| {
                        let prev_dir = derive_dir_key(&k, recv_c2s);
                        Aes256Gcm::new_from_slice(&prev_dir[..]).ok().map(|s| (s, until))
                    });
                    cached_epoch = Some(ep);
                }

                let now = Instant::now();
                if matches!(cur_state.as_ref(), Some((_, until)) if now >= *until) {
                    cur_state = None;
                }
                let prev_expired = matches!(prev_state.as_ref(), Some((_, until)) if now >= *until);
                if prev_expired {
                    prev_state = None;
                    worker_keys.expire_prev();
                }

                let wire_len = buf.wire_len;
                let now_q = current_time_quantum();
                let mut plen = cur_state
                    .as_ref()
                    .and_then(|(s, _)| open_window(s, &mut buf.data, wire_len, now_q));
                if plen.is_some() {
                    if confirmed_epoch != Some(ep) {
                        worker_keys.confirm_tx(ep);
                        confirmed_epoch = Some(ep);
                    }
                    if worker_keys.note_rx_current() > RX_HARD_LIMIT {
                        log_message("[!] RX per-epoch frame limit (2^24) exceeded without a new key; closing link");
                        worker_shutdown.store(true, Ordering::SeqCst);
                        let _ = worker_disconnect.try_send(());
                        plen = None;
                    }
                } else if let Some((ref prev, _)) = prev_state {
                    plen = open_window(prev, &mut buf.data, wire_len, now_q);
                }

                match plen {
                    Some(pl) => {
                        buf.ok = true;
                        buf.payload_len = pl;
                    }
                    None => {
                        buf.ok = false;
                        buf.payload_len = 0;
                    }
                }
                if tx.send(buf).is_err() {
                    break;
                }
            }
        });
    }
    drop(commit_tx);
    drop(worker_rx);

    let (exit_tx, exit_rx) = crossbeam::channel::bounded::<ExitCode>(1);
    let disconnect_trigger = disconnect_tx.clone();
    let exit_tx_clone = exit_tx.clone();
    let commit_keys = keys.clone();
    let commit_rekey_tx = rekey_tx;
    let commit_pool = pool.clone();

    let commit_shutdown = shutdown.clone();
    thread::spawn(move || {
        let mut tun_writer = offload::Writer::with_device(tun, commit_pool.clone(), tun_device);
        let mut replay = ReplayWindow::new();
        let mut reorder: BTreeMap<u64, Box<PacketBuf>> = BTreeMap::new();
        let mut next_ticket: u64 = 0;
        let mut last_prune = Instant::now();
        let mut last_activity = Instant::now();
        let mut expected_tag = [0u8; REKEY_TAG_LEN];
        let mut cached_tag_epoch: Option<u64> = None;

        let poll_local_rekey = || {
            if let Some(ref rk) = commit_rekey_tx {
                if commit_keys.try_begin_rekey() {
                    log_message("[+] Rekey pending; requesting KEX");
                    if rk.try_send(()).is_err() {
                        commit_keys.end_rekey(false);
                    }
                }
            }
        };

        loop {
            if commit_shutdown.load(Ordering::Relaxed) {
                let _ = exit_tx_clone.try_send(ExitCode::Teardown);
                break;
            }
            match commit_rx.recv_timeout(Duration::from_millis(10)) {
                Ok(buf) => {
                    reorder.insert(buf.ticket, buf);
                    if reorder.len() > REORDER_CAP {
                        if let Some((&lowest, _)) = reorder.iter().next() {
                            if lowest > next_ticket {
                                log_message(&format!(
                                    "[!] RX reorder overflow: skipping tickets {}..{}",
                                    next_ticket, lowest
                                ));
                                next_ticket = lowest;
                            }
                        }
                    }

                    if last_prune.elapsed().as_secs() >= 1 {
                        let floor = next_ticket.saturating_sub(8192);
                        reorder.retain(|k, _| *k >= floor);
                        last_prune = Instant::now();
                        poll_local_rekey();
                    }

                    while let Some(buf) = reorder.remove(&next_ticket) {
                        next_ticket = next_ticket.wrapping_add(1);

                        if !buf.ok || buf.payload_len < HDR_SIZE {
                            commit_pool.release(buf);
                            continue;
                        }

                        let base = NONCE_LEN;
                        let ptlen = buf.payload_len;
                        let frame_type = buf.data[base];
                        let seq = u64::from_le_bytes(buf.data[base + 1..base + 9].try_into().unwrap());

                        if !replay.accept(seq) {
                            commit_pool.release(buf);
                            continue;
                        }

                        last_activity = Instant::now();

                        if frame_type == 1u8 {
                            commit_pool.release(buf);
                            continue;
                        }

                        let real_len = u16::from_le_bytes(buf.data[base + 9..base + 11].try_into().unwrap()) as usize;
                        if HDR_SIZE + real_len > ptlen {
                            commit_pool.release(buf);
                            continue;
                        }
                        let frame = &buf.data[base + HDR_SIZE..base + HDR_SIZE + real_len];
                        let payload = match frame_type {
                            offload::FRAME_TYPE => offload::rekey_payload(frame).unwrap_or(&[]),
                            0 => frame,
                            _ => { commit_pool.release(buf); continue; }
                        };

                        if commit_rekey_tx.is_some() {
                            if payload.len() >= REKEY_TAG_LEN {
                                let ep = commit_keys.epoch();
                                if cached_tag_epoch != Some(ep) {
                                    let cur = commit_keys.current();
                                    expected_tag.copy_from_slice(&Sha512::digest(&cur[..]));
                                    cached_tag_epoch = Some(ep);
                                }
                                if payload[payload.len() - REKEY_TAG_LEN..] == expected_tag {
                                    log_message("[+] RX rekey trigger verified; rekey pending");
                                    commit_keys.request_rekey();
                                    poll_local_rekey();
                                    commit_pool.release(buf);
                                    continue;
                                }
                            }
                        }

                        if frame_type == offload::FRAME_TYPE {
                            if let Err(e) = tun_writer.push(buf, real_len, &commit_shutdown) {
                                if e.kind() != std::io::ErrorKind::InvalidData {
                                    log_message(&format!("[!] RX offload injection failed: {}", e));
                                }
                            }
                        } else {
                            commit_pool.release(buf);
                        }
                    }
                }
                Err(crossbeam::channel::RecvTimeoutError::Timeout) => {
                    tun_writer.expire();
                    poll_local_rekey();
                    if last_activity.elapsed() > HEARTBEAT_TIMEOUT {
                        let _ = exit_tx_clone.send(ExitCode::Teardown);
                        let _ = disconnect_trigger.send(());
                        break;
                    }
                }
                Err(crossbeam::channel::RecvTimeoutError::Disconnected) => {
                    let _ = exit_tx_clone.send(ExitCode::Teardown);
                    break;
                }
            }
        }
    });

    let mut ticket: u64 = 0;
    let mut posted = pool.acquire();

    loop {
        if shutdown.load(Ordering::Relaxed) {
            return exit_rx.recv().unwrap_or(ExitCode::Teardown);
        }

        if let Ok(exit_reason) = exit_rx.try_recv() {
            return exit_reason;
        }

        let mut received = 0usize;
        while received < RECV_BATCH_MAX {
            let mut iov = iovec {
                iov_base: posted.data.inline.as_mut_ptr() as *mut c_void,
                iov_len: WIRE_BUF_SIZE,
            };
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            let res = unsafe { libc::recvmsg(sock_fd, &mut msg, 0) };

            if res < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::Interrupted {
                    break;
                }
                if !disconnect_tx.is_empty() {
                    return exit_rx.recv().unwrap_or(ExitCode::Teardown);
                }
                thread::sleep(Duration::from_millis(1)); 
                break;
            }

            let len = res as usize;
            if msg.msg_flags & libc::MSG_TRUNC != 0 || len < OVERHEAD || len > WIRE_BUF_SIZE {
                RECV_BAD.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            RECV_PKTS.fetch_add(1, Ordering::Relaxed);
            RECV_BYTES.fetch_add(len as u64, Ordering::Relaxed);

            let mut filled = mem::replace(&mut posted, pool.acquire());
            filled.wire_len = len;
            filled.ticket = ticket;
            ticket = ticket.wrapping_add(1);
            received += 1;

            if worker_tx.send(filled).is_err() {
                return exit_rx.recv().unwrap_or(ExitCode::Teardown);
            }
        }

        if received == 0 {
            wait_fd(sock_fd, POLLIN, IDLE_POLL_MS);
        }
    }
}

#[cfg(test)]
mod key_policy_tests {
    use super::*;
    use std::time::Duration;

    fn sealed(aead: &mut TxAead, body: &[u8]) -> Option<Box<PacketBuf>> {
        let mut buf = new_buf();
        buf.data.inline[NONCE_LEN..NONCE_LEN + body.len()].copy_from_slice(body);
        buf.plain_len = body.len();
        aead.seal_in_place(&mut buf, 0).then_some(buf)
    }

    #[test]
    fn rekey_is_requested_at_2_pow_23_frames() {
        let mut b = TxBudget::new(0);
        assert_eq!(b.on_frame(0, 0), (false, Budget::Send));
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT - 1).1, Budget::Send);
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT).1, Budget::SendAndRequestRekey);
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT + 1).1, Budget::Send, "the request is raised once per epoch");
        assert_eq!(TX_SOFT_LIMIT, 1 << 23);
    }

    #[test]
    fn link_is_closed_at_2_pow_24_frames() {
        let mut b = TxBudget::new(0);
        assert_eq!(b.on_frame(0, TX_HARD_LIMIT - 1).1, Budget::SendAndRequestRekey);
        assert_eq!(b.on_frame(0, TX_HARD_LIMIT).1, Budget::Close);
        assert_eq!(TX_HARD_LIMIT, 1 << 24);
        assert_eq!(RX_HARD_LIMIT, TX_HARD_LIMIT);
    }

    #[test]
    fn frame_count_resets_only_when_the_transmit_epoch_changes() {
        let mut b = TxBudget::new(0);
        let start = 5_000_000u64;
        assert_eq!(b.on_frame(0, start).1, Budget::Send);
        assert_eq!(b.on_frame(0, TX_HARD_LIMIT).1, Budget::Close);
        let mut b = TxBudget::new(0);
        assert_eq!(b.on_frame(1, start), (true, Budget::Send));
        assert_eq!(b.on_frame(1, start + TX_HARD_LIMIT - 1).1, Budget::SendAndRequestRekey);
        assert_eq!(b.on_frame(1, start + TX_HARD_LIMIT).1, Budget::Close);
        assert_eq!(b.on_frame(2, start + TX_HARD_LIMIT + 1), (true, Budget::Send));
    }

    #[test]
    fn nonces_are_random_and_independently_seeded_per_state_and_epoch() {
        start_quantum_ticker();
        let until = Instant::now() + Duration::from_secs(60);
        let key = [3u8; 32];
        let mut a = TxAead::new(&key, until).unwrap();
        let mut b = TxAead::new(&key, until).unwrap();
        let a1 = sealed(&mut a, b"x").unwrap();
        let a2 = sealed(&mut a, b"x").unwrap();
        let b1 = sealed(&mut b, b"x").unwrap();
        let n = |p: &PacketBuf| p.data.inline[..NONCE_LEN].to_vec();
        assert_ne!(n(&a1), n(&a2), "consecutive frames get fresh nonces");
        assert_ne!(n(&a1), n(&b1), "two states for the same key are seeded independently");
        let ks = KeyState::new([4u8; 32]);
        let mut e0 = TxAead::for_epoch(&ks, 0, true).unwrap();
        ks.rotate([5u8; 32], true);
        let mut e1 = TxAead::for_epoch(&ks, 1, true).unwrap();
        let f0 = sealed(&mut e0, b"y").unwrap();
        let f1 = sealed(&mut e1, b"y").unwrap();
        assert_ne!(n(&f0), n(&f1));
        assert_ne!(f0.data.inline[..f0.wire_len], f1.data.inline[..f1.wire_len]);
    }

    #[test]
    fn nothing_is_sealed_with_an_expired_key() {
        start_quantum_ticker();
        let mut a = TxAead::new(&[3u8; 32], Instant::now()).unwrap();
        assert!(sealed(&mut a, b"late").is_none());
        let t0 = Instant::now() - Duration::from_secs(451);
        let ks = KeyState::new_at([4u8; 32], t0);
        assert!(TxAead::for_epoch(&ks, 0, true).is_none());
    }

    #[test]
    fn nothing_is_opened_with_an_expired_key() {
        let t0 = Instant::now() - Duration::from_secs(451);
        let ks = KeyState::new_at([4u8; 32], t0);
        let (cur, prev) = ks.usable_keys();
        assert!(cur.is_none() && prev.is_none());
    }

    #[test]
    fn aad_rejects_frames_outside_the_accepted_time_window() {
        start_quantum_ticker();
        let dir = [6u8; 32];
        let cipher = Aes256Gcm::new_from_slice(&dir).unwrap();
        let q = current_time_quantum();
        for (off, ok) in [(0i64, true), (-1, true), (1, true), (-2, false), (2, false), (10, false)] {
            let mut buf = new_buf();
            buf.data.inline[..NONCE_LEN].copy_from_slice(&[9u8; NONCE_LEN]);
            buf.data.inline[NONCE_LEN..NONCE_LEN + 4].copy_from_slice(b"data");
            let aad = quantum_aad((q as i64 + off) as u64);
            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&[9u8; NONCE_LEN]), &aad, &mut buf.data.inline[NONCE_LEN..NONCE_LEN + 4])
                .unwrap();
            buf.data.inline[NONCE_LEN + 4..NONCE_LEN + 4 + TAG_LEN].copy_from_slice(&tag);
            let wire = NONCE_LEN + 4 + TAG_LEN;
            assert_eq!(open_window(&cipher, &mut buf.data.inline, wire, q).is_some(), ok, "quantum offset {off}");
        }
    }

    #[test]
    fn replay_protection_continues_across_rekeys() {
        let mut w = ReplayWindow::new();
        for s in 0..100 {
            assert!(w.accept(s));
        }
        for s in 100..200 {
            assert!(w.accept(s));
        }
        assert!(!w.accept(50), "a frame from before the rekey cannot be replayed after it");
        assert!(!w.accept(150), "duplicate after the rekey");
        assert!(w.accept(250));
        assert!(w.accept(210), "limited reordering inside the window is allowed once");
        assert!(!w.accept(210));
        assert!(w.accept(250 + REPLAY_WINDOW as u64));
        assert!(!w.accept(250), "frames older than the window are dropped");
    }
}
