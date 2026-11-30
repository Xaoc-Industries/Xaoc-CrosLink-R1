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
use libc::{sendmmsg, recvmmsg, mmsghdr, iovec, c_void, fcntl, F_SETFL, O_NONBLOCK, setsockopt, SOL_SOCKET, SO_SNDBUF, SO_RCVBUF, poll, pollfd, POLLIN, POLLOUT};
use std::time::{Instant, Duration};
use std::thread;
use std::ptr;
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
#[path = "txrx_offload.rs"]
mod offload;
pub(crate) fn padding_plain_len(bucket_size: u16) -> usize {
    if bucket_size == 0 { 0 } else {
        (bucket_size as usize).min(HDR_SIZE + offload::MAX_CHUNK) + offload::META_LEN
    }
}

const REPLAY_WINDOW: usize = 16384;
const SEND_BATCH_MAX: usize = 128;
const RECV_BATCH_MAX: usize = 128;
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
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
    segment: Option<udp_offload::Segment>,
}
impl std::ops::Deref for PacketData {
    type Target = [u8];
    #[inline(always)]
    fn deref(&self) -> &[u8] {
        match &self.segment { Some(s) => s, None => &self.inline }
    }
}
impl std::ops::DerefMut for PacketData {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [u8] {
        match &mut self.segment { Some(s) => s, None => &mut self.inline }
    }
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
        data: PacketData { inline: [0u8; WIRE_BUF_SIZE], segment: None },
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
    fn release(&self, mut buf: Box<PacketBuf>) {
        buf.data.segment = None;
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

    let buf_sz: libc::c_int = 16_777_216;
    unsafe {
        setsockopt(sock_fd, SOL_SOCKET, SO_SNDBUF,
                   &buf_sz as *const _ as *const c_void,
                   std::mem::size_of::<libc::c_int>() as u32);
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
        let mut iov: Vec<iovec> = vec![iovec { iov_base: ptr::null_mut(), iov_len: 0 }; SEND_BATCH_MAX];
        let mut hdr: Vec<mmsghdr> = (0..SEND_BATCH_MAX)
            .map(|_| mmsghdr { msg_hdr: unsafe { mem::zeroed() }, msg_len: 0 })
            .collect();

        let mut udp_tx = udp_offload::Tx::new();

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
                    flush_tx_batch(sock_fd, &mut batch, &mut iov, &mut hdr, &commit_pool, &mut udp_tx);
                }
            }
            if !batch.is_empty() {
                flush_tx_batch(sock_fd, &mut batch, &mut iov, &mut hdr, &commit_pool, &mut udp_tx);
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

fn flush_tx_batch(
    sock_fd: RawFd,
    batch: &mut Vec<Box<PacketBuf>>,
    iov: &mut [iovec],
    hdr: &mut [mmsghdr],
    pool: &BufPool,
    udp_tx: &mut udp_offload::Tx,
) {
    let n = batch.len();
    if n == 0 { return; }
    for i in 0..n {
        iov[i].iov_base = batch[i].data.inline.as_mut_ptr().cast();
        iov[i].iov_len = batch[i].wire_len;
    }
    udp_tx.send(sock_fd, &mut iov[..n], hdr);
    for b in batch.drain(..) { pool.release(b); }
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
    let buf_sz: libc::c_int = 67_108_864;
    unsafe {
        setsockopt(sock_fd, SOL_SOCKET, SO_RCVBUF,
                   &buf_sz as *const _ as *const c_void,
                   std::mem::size_of::<libc::c_int>() as u32);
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

    if let Some(_enabled) = udp_offload::GroEnabled::try_new(sock_fd) {
        log_message("[+] RX UDP GRO: packed pooled buffers, 128-message batches, 32 MiB maximum");
        let result = receive_gro(sock_fd, &pool, &worker_tx, &shutdown, &exit_rx);
        let _ = disconnect_tx.try_send(());
        return result;
    }

    let mut posted: Vec<Box<PacketBuf>> = (0..RECV_BATCH_MAX).map(|_| pool.acquire()).collect();
    let mut iovecs: Vec<iovec> = (0..RECV_BATCH_MAX)
        .map(|i| iovec {
            iov_base: posted[i].data.inline.as_mut_ptr() as *mut c_void,
            iov_len: WIRE_BUF_SIZE,
        })
        .collect();
    let mut hdrs: Vec<mmsghdr> = (0..RECV_BATCH_MAX)
        .map(|i| {
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = unsafe { iovecs.as_mut_ptr().add(i) };
            msg.msg_iovlen = 1;
            mmsghdr { msg_hdr: msg, msg_len: 0 }
        })
        .collect();

    let mut ticket: u64 = 0;

    loop {
        if shutdown.load(Ordering::Relaxed) {
            return exit_rx.recv().unwrap_or(ExitCode::Teardown);
        }

        if let Ok(exit_reason) = exit_rx.try_recv() {
            return exit_reason;
        }

        let res = unsafe {
            recvmmsg(sock_fd, hdrs.as_mut_ptr(), RECV_BATCH_MAX as u32, 0, ptr::null_mut())
        };

        if res <= 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::Interrupted {
                wait_fd(sock_fd, POLLIN, IDLE_POLL_MS);
                continue;
            }
            if !disconnect_tx.is_empty() {
                return exit_rx.recv().unwrap_or(ExitCode::Teardown);
            }
            continue;
        }

        let count = res as usize;
        for i in 0..count {
            let len = hdrs[i].msg_len as usize;
            if hdrs[i].msg_hdr.msg_flags & libc::MSG_TRUNC != 0 || len < OVERHEAD || len > WIRE_BUF_SIZE {
                continue;
            }

            let mut filled = mem::replace(&mut posted[i], pool.acquire());
            filled.wire_len = len;
            filled.ticket = ticket;
            ticket = ticket.wrapping_add(1);

            iovecs[i].iov_base = posted[i].data.inline.as_mut_ptr() as *mut c_void;
            iovecs[i].iov_len = WIRE_BUF_SIZE;

            if worker_tx.send(filled).is_err() {
                return exit_rx.recv().unwrap_or(ExitCode::Teardown);
            }
        }
    }
}

mod udp_offload {
    use super::*;
    use std::ops::{Deref, DerefMut};
    use std::ptr::NonNull;
    use std::sync::{Weak, atomic::{AtomicUsize, fence}};

    pub(super) const RECEIVE_SIZE: usize = 65536;
    const SLAB_SIZE: usize = RECEIVE_SIZE * 2;
    const SLAB_COUNT: usize = 256;
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;
    const GSO_MAX_BYTES: usize = 65507;
    const GSO_MAX_SEGMENTS: usize = 64;

    fn allowed(name: &str) -> bool {
        std::env::var_os("QNYX_UDP_OFFLOAD").as_deref() != Some(std::ffi::OsStr::new("0"))
            && std::env::var_os(name).as_deref() != Some(std::ffi::OsStr::new("0"))
    }

    pub(super) struct GroEnabled(RawFd);
    impl GroEnabled {
        pub(super) fn try_new(fd: RawFd) -> Option<Self> {
            if !allowed("QNYX_UDP_GRO") { return None; }
            let on: libc::c_int = 1;
            let rc = unsafe { setsockopt(fd, libc::IPPROTO_UDP, UDP_GRO,
                &on as *const _ as *const c_void, mem::size_of_val(&on) as libc::socklen_t) };
            if rc == 0 { Some(Self(fd)) } else {
                log_message(&format!("[i] UDP GRO unavailable; ordinary RX: {}", std::io::Error::last_os_error()));
                None
            }
        }
    }
    impl Drop for GroEnabled {
        fn drop(&mut self) {
            let off: libc::c_int = 0;
            unsafe { setsockopt(self.0, libc::IPPROTO_UDP, UDP_GRO,
                &off as *const _ as *const c_void, mem::size_of_val(&off) as libc::socklen_t); }
        }
    }

    #[repr(C, align(64))]
    struct Slab {
        refs: AtomicUsize,
        bytes: NonNull<u8>,
        recycle: Weak<PoolInner>,
    }

    unsafe impl Send for Slab {}
    unsafe impl Sync for Slab {}
    impl Drop for Slab {
        fn drop(&mut self) {
            unsafe { drop(Box::from_raw(ptr::slice_from_raw_parts_mut(self.bytes.as_ptr(), SLAB_SIZE))); }
        }
    }
    struct PoolInner {
        give: Sender<Box<Slab>>,
        take: Receiver<Box<Slab>>,
    }
    pub(super) struct Pool(Arc<PoolInner>);
    impl Pool {
        pub(super) fn new() -> Self {
            let (give, take) = bounded(SLAB_COUNT);
            let inner = Arc::new(PoolInner { give, take });
            for _ in 0..SLAB_COUNT {
                let bytes = vec![0u8; SLAB_SIZE].into_boxed_slice();
                let slab = Box::new(Slab {
                    refs: AtomicUsize::new(0),
                    bytes: NonNull::new(Box::into_raw(bytes) as *mut u8).unwrap(),
                    recycle: Arc::downgrade(&inner),
                });
                assert!(inner.give.try_send(slab).is_ok());
            }
            Self(inner)
        }
        #[inline]
        pub(super) fn acquire(&self) -> Option<Posted> {
            let slab = self.0.take.try_recv().ok()?;
            slab.refs.store(1, Ordering::Relaxed);
            Some(Posted { slab: NonNull::new(Box::into_raw(slab)).unwrap(), used: 0 })
        }
    }

    #[inline]
    unsafe fn release(slab: NonNull<Slab>, count: usize) {
        if count == 0 { return; }
        if slab.as_ref().refs.fetch_sub(count, Ordering::Release) == count {
            fence(Ordering::Acquire);
            let owned = Box::from_raw(slab.as_ptr());
            if let Some(pool) = owned.recycle.upgrade() {
                let _ = pool.give.try_send(owned);
            }
        }
    }
    pub(super) struct Posted {
        slab: NonNull<Slab>,
        used: usize,
    }
    unsafe impl Send for Posted {}
    impl Posted {
        #[inline]
        pub(super) fn ready(&self) -> bool { SLAB_SIZE - self.used >= RECEIVE_SIZE }
        #[inline]
        pub(super) fn receive_ptr(&mut self) -> *mut c_void {
            assert!(self.ready());
            unsafe { self.slab.as_ref().bytes.as_ptr().add(self.used).cast() }
        }
        pub(super) fn finish(&mut self, len: usize, size: usize) -> Segments {
            assert!(valid_geometry(len, size) && self.ready());
            let count = (len + size - 1) / size;
            unsafe { self.slab.as_ref().refs.fetch_add(count, Ordering::Relaxed); }
            let start = self.used;
            self.used += (len + 63) & !63;
            Segments { slab: self.slab, next: start, end: start + len, size, remaining: count }
        }
    }
    impl Drop for Posted {
        #[inline]
        fn drop(&mut self) { unsafe { release(self.slab, 1); } }
    }
    pub(super) struct Segments {
        slab: NonNull<Slab>,
        next: usize,
        end: usize,
        size: usize,
        remaining: usize,
    }
    impl Iterator for Segments {
        type Item = Segment;
        #[inline]
        fn next(&mut self) -> Option<Segment> {
            if self.remaining == 0 { return None; }
            let offset = self.next;
            let len = self.size.min(self.end - offset);
            self.next += len;
            self.remaining -= 1;
            Some(Segment { slab: self.slab, offset, len })
        }
    }
    impl Drop for Segments {
        fn drop(&mut self) { unsafe { release(self.slab, self.remaining); } }
    }
    pub(super) struct Segment {
        slab: NonNull<Slab>,
        offset: usize,
        len: usize,
    }
    unsafe impl Send for Segment {}
    unsafe impl Sync for Segment {}
    impl Deref for Segment {
        type Target = [u8];
        #[inline(always)]
        fn deref(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.slab.as_ref().bytes.as_ptr().add(self.offset), self.len) }
        }
    }
    impl DerefMut for Segment {
        #[inline(always)]
        fn deref_mut(&mut self) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.slab.as_ref().bytes.as_ptr().add(self.offset), self.len) }
        }
    }
    impl Drop for Segment {
        #[inline]
        fn drop(&mut self) { unsafe { release(self.slab, 1); } }
    }

    pub(super) struct Control(pub(super) [usize; 8]);
    impl Control {
        pub(super) fn capacity(&self) -> usize { mem::size_of_val(&self.0) }
        pub(super) fn as_mut_ptr(&mut self) -> *mut c_void { self.0.as_mut_ptr().cast() }
        pub(super) fn segment_size(&self, used: usize) -> Result<Option<usize>, ()> {
            if used > self.capacity() { return Err(()); }
            let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
            let align = mem::size_of::<usize>();
            let base = self.0.as_ptr().cast::<u8>();
            let mut offset = 0usize;
            let mut result = None;
            while used.saturating_sub(offset) >= mem::size_of::<libc::cmsghdr>() {
                let h = unsafe { ptr::read_unaligned(base.add(offset).cast::<libc::cmsghdr>()) };
                let len = h.cmsg_len as usize;
                if len < header_len || len > used - offset { return Err(()); }
                if h.cmsg_level == libc::IPPROTO_UDP && h.cmsg_type == UDP_GRO {
                    if result.is_some() || len != header_len + mem::size_of::<libc::c_int>() { return Err(()); }
                    let size = unsafe { ptr::read_unaligned(base.add(offset + header_len).cast::<libc::c_int>()) };
                    if size <= 0 { return Err(()); }
                    result = Some(size as usize);
                }
                offset = offset.checked_add(len.checked_add(align - 1).ok_or(())? & !(align - 1)).ok_or(())?;
            }
            Ok(result)
        }
        fn set_gso(&mut self, size: u16) -> usize {
            let base = self.as_mut_ptr();
            unsafe {
                let h = base.cast::<libc::cmsghdr>();
                (*h).cmsg_level = libc::IPPROTO_UDP;
                (*h).cmsg_type = UDP_SEGMENT;
                (*h).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as _) as _;
                ptr::write_unaligned(libc::CMSG_DATA(h).cast::<u16>(), size);
                libc::CMSG_SPACE(mem::size_of::<u16>() as _) as usize
            }
        }
    }
    #[inline]
    pub(super) fn valid_geometry(len: usize, size: usize) -> bool {
        if len == 0 || len > RECEIVE_SIZE || !(OVERHEAD..=WIRE_BUF_SIZE).contains(&size)
            || size > len { return false; }
        let tail = len % size;
        tail == 0 || tail >= OVERHEAD
    }

    pub(super) struct Tx {
        enabled: bool,
        control: Vec<Control>,
        ends: [usize; SEND_BATCH_MAX],
        reported: bool,
    }
    impl Tx {
        pub(super) fn new() -> Self {
            Self { enabled: allowed("QNYX_UDP_GSO"),
                control: (0..SEND_BATCH_MAX).map(|_| Control([0; 8])).collect(),
                ends: [0; SEND_BATCH_MAX], reported: false }
        }
        fn prepare(&mut self, iov: &mut [iovec], hdr: &mut [mmsghdr]) -> usize {
            let mut first = 0;
            let mut messages = 0;
            while first < iov.len() {
                let size = iov[first].iov_len;
                let mut end = first + 1;
                let mut bytes = size;
                while self.enabled && end < iov.len() && end - first < GSO_MAX_SEGMENTS {
                    let next = iov[end].iov_len;
                    if next > size || bytes + next > GSO_MAX_BYTES { break; }
                    bytes += next;
                    end += 1;
                    if next < size { break; }
                }
                let msg = &mut hdr[messages];
                msg.msg_hdr.msg_iov = unsafe { iov.as_mut_ptr().add(first) };
                msg.msg_hdr.msg_iovlen = end - first;
                msg.msg_hdr.msg_control = ptr::null_mut();
                msg.msg_hdr.msg_controllen = 0;
                msg.msg_len = 0;
                if end - first > 1 {
                    msg.msg_hdr.msg_controllen = self.control[messages].set_gso(size as u16);
                    msg.msg_hdr.msg_control = self.control[messages].as_mut_ptr();
                }
                self.ends[messages] = end;
                first = end;
                messages += 1;
            }
            messages
        }
        pub(super) fn send(&mut self, fd: RawFd, iov: &mut [iovec], hdr: &mut [mmsghdr]) {
            self.send_with(fd, iov, hdr, &mut |fd, messages, count| {
                let n = unsafe { sendmmsg(fd, messages, count as u32, 0) };
                if n > 0 { Ok(n as usize) } else { Err(std::io::Error::last_os_error()) }
            });
        }
        #[inline]
        pub(super) fn send_with(
            &mut self, fd: RawFd, iov: &mut [iovec], hdr: &mut [mmsghdr],
            call: &mut impl FnMut(RawFd, *mut mmsghdr, usize) -> std::io::Result<usize>,
        ) {
            let messages = self.prepare(iov, hdr);
            let mut sent = 0;
            while sent < messages {
                let e = match call(fd, unsafe { hdr.as_mut_ptr().add(sent) }, messages - sent) {
                    Ok(n) => {
                        if n == 0 || n > messages - sent { break; }
                        if !self.reported && messages < iov.len() {
                            log_message("[+] TX UDP GSO active (scatter/gather, no ciphertext concatenation)");
                            self.reported = true;
                        }
                        sent += n;
                        continue;
                    }
                    Err(e) => e,
                };
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    wait_fd(fd, POLLOUT, IDLE_POLL_MS);
                    continue;
                }
                
                let first = if sent == 0 { 0 } else { self.ends[sent - 1] };
                let unsupported = matches!(e.raw_os_error(), Some(5 | 22 | 95 | 92));
                if self.enabled && messages < iov.len() && unsupported {
                    self.enabled = false;
                    log_message(&format!("[i] UDP GSO unsupported ({}); retrying unsent datagrams without GSO", e));
                    self.send_with(fd, &mut iov[first..], hdr, call);
                }
                break;
            }
        }
    }
}

fn receive_gro(
    fd: RawFd,
    pool: &BufPool,
    worker_tx: &Sender<Box<PacketBuf>>,
    shutdown: &AtomicBool,
    exit_rx: &Receiver<ExitCode>,
) -> ExitCode {
    let slabs = udp_offload::Pool::new();
    let mut slots: Vec<Option<udp_offload::Posted>> = (0..RECV_BATCH_MAX)
        .map(|_| slabs.acquire()).collect();
    let mut indices = [0usize; RECV_BATCH_MAX];
    let mut control: Vec<_> = (0..RECV_BATCH_MAX).map(|_| udp_offload::Control([0; 8])).collect();
    let mut iov: Vec<iovec> = (0..RECV_BATCH_MAX).map(|_| iovec {
        iov_base: ptr::null_mut(), iov_len: udp_offload::RECEIVE_SIZE }).collect();
    let mut hdr: Vec<mmsghdr> = (0..RECV_BATCH_MAX)
        .map(|i| {
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = unsafe { iov.as_mut_ptr().add(i) };
            msg.msg_iovlen = 1;
            msg.msg_control = control[i].as_mut_ptr();
            mmsghdr { msg_hdr: msg, msg_len: 0 }
        }).collect();
    let mut ticket = 0u64;
    let mut calls = 0u64;
    let mut records = 0u64;
    let mut datagrams = 0u64;
    let mut aggregates = 0u64;
    let mut truncated = 0u64;
    let mut malformed = 0u64;
    let mut pool_waits = 0u64;
    let mut last_report = Instant::now();
    loop {
        if shutdown.load(Ordering::Relaxed) { return ExitCode::Teardown; }
        if let Ok(reason) = exit_rx.try_recv() { return reason; }
        let mut active = 0;
        for (slot_index, slot) in slots.iter_mut().enumerate() {
            if slot.as_ref().map_or(false, |s| !s.ready()) { *slot = None; }
            if slot.is_none() { *slot = slabs.acquire(); }
            if let Some(s) = slot {
                indices[active] = slot_index;
                iov[active].iov_base = s.receive_ptr();
                hdr[active].msg_hdr.msg_controllen = control[active].capacity();
                hdr[active].msg_hdr.msg_flags = 0;
                hdr[active].msg_len = 0;
                active += 1;
            }
        }
        if active == 0 {
            pool_waits += 1;
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        let n = unsafe { recvmmsg(fd, hdr.as_mut_ptr(), active as u32,
            libc::MSG_DONTWAIT, ptr::null_mut()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted { continue; }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                wait_fd(fd, POLLIN, IDLE_POLL_MS);
                continue;
            }
            log_message(&format!("[!] UDP GRO receive failed: {}", e));
            return ExitCode::Teardown;
        }
        for i in 0..n as usize {
            if hdr[i].msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                truncated += 1;
                continue;
            }
            let len = hdr[i].msg_len as usize;
            let size = match control[i].segment_size(hdr[i].msg_hdr.msg_controllen as usize) {
                Ok(Some(size)) => size,
                Ok(None) => len,
                Err(()) => { malformed += 1; continue; }
            };
            if !udp_offload::valid_geometry(len, size) { malformed += 1; continue; }
            records += 1;
            aggregates += u64::from(len > size);
            datagrams += ((len + size - 1) / size) as u64;
            let posted = slots[indices[i]].as_mut().unwrap();
            for segment in posted.finish(len, size) {
                let mut packet = pool.acquire();
                packet.wire_len = segment.len();
                packet.data.segment = Some(segment);
                packet.ticket = ticket;
                ticket = ticket.wrapping_add(1);
                match worker_tx.try_send(packet) {
                    Ok(()) => (),
                    Err(crossbeam::channel::TrySendError::Disconnected(_)) => return ExitCode::Teardown,
                    Err(crossbeam::channel::TrySendError::Full(packet)) => {
                        if !send_rx_slow(worker_tx, packet, shutdown, exit_rx) { return ExitCode::Teardown; }
                    }
                }
            }
        }
        calls += 1;
        if calls & 255 == 0 && last_report.elapsed() >= Duration::from_secs(1) {
            log_message(&format!(
                "[i] UDP RX: datagrams={} records={} gro={} avg={:.2} trunc={} malformed={} pool_waits={}",
                datagrams, records, aggregates, datagrams as f64 / records.max(1) as f64,
                truncated, malformed, pool_waits));
            records = 0; datagrams = 0; aggregates = 0;
            truncated = 0; malformed = 0; pool_waits = 0;
            last_report = Instant::now();
        }
    }
}

#[cold]
fn send_rx_slow(
    tx: &Sender<Box<PacketBuf>>, mut packet: Box<PacketBuf>,
    shutdown: &AtomicBool, exit_rx: &Receiver<ExitCode>,
) -> bool {
    loop {
        if shutdown.load(Ordering::Relaxed) || exit_rx.try_recv().is_ok() { return false; }
        match tx.send_timeout(packet, Duration::from_millis(10)) {
            Ok(()) => return true,
            Err(crossbeam::channel::SendTimeoutError::Disconnected(_)) => return false,
            Err(crossbeam::channel::SendTimeoutError::Timeout(returned)) => packet = returned,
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
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT + 1).1, Budget::Send);
        assert_eq!(TX_SOFT_LIMIT, 1 << 23);
    }

    #[test]
    fn rekey_request_repeats_until_the_epoch_changes() {
        let mut b = TxBudget::new(0);
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT).1, Budget::SendAndRequestRekey);
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT + TX_REKEY_REPEAT - 1).1, Budget::Send);
        assert_eq!(b.on_frame(0, TX_SOFT_LIMIT + TX_REKEY_REPEAT).1, Budget::SendAndRequestRekey, "repeated if the first was lost");
        assert_eq!(b.on_frame(1, TX_SOFT_LIMIT + TX_REKEY_REPEAT + 1), (true, Budget::Send), "a new epoch stops the repeats");
        assert!((TX_HARD_LIMIT - TX_SOFT_LIMIT) / TX_REKEY_REPEAT >= 8, "several repeats fit before the hard limit");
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
