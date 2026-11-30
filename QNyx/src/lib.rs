#[cfg(not(target_os = "qnx"))]
mod txrx;
#[cfg(target_os = "qnx")]
#[path = "qnx/txrx.rs"]
mod txrx;
#[cfg(target_os = "qnx")]
mod qnx;
mod pqcrypto;
mod tun;
mod leases;
mod keystate;
#[cfg(not(target_os = "android"))]
mod daemon;
#[cfg(target_os = "linux")]
mod installer;
#[cfg(target_os = "android")]
mod client_android;
#[cfg(target_os = "android")]
mod android_jni;

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
#[cfg_attr(target_os = "qnx", allow(unused_imports))]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use crossbeam::channel::{bounded, Receiver, Sender};
#[cfg_attr(target_os = "qnx", allow(unused_imports))]
use std::process::Command;
use zeroize::Zeroizing;
use sha2::{Digest, Sha512};

use crate::tun::{create_tun, set_mtu};
#[cfg(target_os = "qnx")]
pub(crate) use crate::qnx::net::{
    arm_kill_switch, configure_interface, disarm_kill_switch, pin_host_route,
    set_default_via_tunnel, set_ipv4_forwarding, teardown_link,
};
#[cfg(not(target_os = "android"))]
use crate::pqcrypto::ml_dsa_generator;
use crate::txrx::{tx, rx, TxPayload};
use crate::keystate::KeyState;


#[cfg(not(target_os = "android"))]
const DEFAULT_LOG_PATH: &str = "/var/log/qnyx.log";
#[cfg(not(target_os = "android"))]
static LOG_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();


#[cfg(not(target_os = "android"))]
pub(crate) fn set_log_path(p: std::path::PathBuf) {
    let _ = LOG_PATH.set(p);
}
const TEARDOWN_GRACE: Duration = Duration::from_millis(250);
const RECONNECT_BACKOFF_MIN_SECS: u64 = 2;
const RECONNECT_BACKOFF_MAX_SECS: u64 = 60;
const RECONNECT_STABLE_SECS: u64 = 60;
const HEARTBEAT_SECS: u64 = 10;
const PEER_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const REKEY_RETRY: Duration = Duration::from_secs(10);
const MAX_INFLIGHT_KEX: usize = 32;
const MAX_INFLIGHT_KEX_PER_IP: u32 = 4;
const APPROVED_KEYS_REFRESH: Duration = Duration::from_secs(5);

mod poisson_cover {
    use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes256Gcm, Nonce};
    use anyhow::{Context, Result};
    use chacha20_cover::ChaCha20Rng;
    use rand_cover::{distr::{Distribution, Open01}, rngs::SysRng, Rng, SeedableRng};
    use std::net::UdpSocket;
    use std::sync::{atomic::{AtomicBool, Ordering}, Arc};
    use std::thread;
    use std::time::{Duration, Instant};
    use zeroize::{Zeroize, Zeroizing};

    use crate::pqcrypto::draw_cover_pps;

    const NONCE_LEN: usize = 12;
    const TRAILER_LEN: usize = 16;

    pub(super) struct Worker {
        packet_rng: ChaCha20Rng,
        timing_rng: ChaCha20Rng,
        packet: Vec<u8>,
        body_len: usize,
        cover_pps: f64,
    }

    impl Worker {
        pub(super) fn for_padding(bucket_size: u16) -> Result<Option<Self>> {
            if bucket_size == 0 {
                return Ok(None);
            }
            let body_len = crate::txrx::padding_plain_len(bucket_size);
            let cover_pps = draw_cover_pps().context("Could not draw cover rate")?;
            Ok(Some(Self {
                packet_rng: ChaCha20Rng::try_from_rng(&mut SysRng)
                    .context("Could not seed cover-packet RNG")?,
                timing_rng: ChaCha20Rng::try_from_rng(&mut SysRng)
                    .context("Could not seed cover-timing RNG")?,
                packet: vec![0u8; NONCE_LEN + body_len + TRAILER_LEN],
                body_len,
                cover_pps,
            }))
        }

        pub(super) fn cover_pps(&self) -> f64 {
            self.cover_pps
        }

        pub(super) fn wire_len(&self) -> usize {
            self.packet.len()
        }

        fn fill_packet(&mut self) -> Result<()> {
            let body_len = self.body_len;
            let (nonce, rest) = self.packet.split_at_mut(NONCE_LEN);
            let (body, trailer) = rest.split_at_mut(body_len);
            body.fill(0x00);
            let mut key = Zeroizing::new([0u8; 32]);
            self.packet_rng.fill_bytes(&mut key[..]);
            self.packet_rng.fill_bytes(nonce);
            let cipher = Aes256Gcm::new_from_slice(&key[..])
                .map_err(|_| anyhow::anyhow!("Invalid cover AES key length"))?;
            key.zeroize();
            let mut tag = cipher.encrypt_in_place_detached(Nonce::from_slice(nonce), b"", body)
                .map_err(|_| anyhow::anyhow!("Cover AES-GCM encryption failed"))?;
            tag.as_mut_slice().zeroize();
            drop(cipher);
            self.packet_rng.fill_bytes(trailer);
            Ok(())
        }

        pub(super) fn run(
            mut self,
            sock: Arc<UdpSocket>,
            shutdown: Arc<AtomicBool>,
        ) -> Result<()> {
            let socket = socket2::SockRef::from(sock.as_ref());
            let wire_len = self.packet.len();
            let cover_pps = self.cover_pps;
            let mut deadline = Instant::now();
            while !shutdown.load(Ordering::SeqCst) {
                self.fill_packet()?;
                deadline = deadline.checked_add(exponential_gap(&mut self.timing_rng, cover_pps)?)
                    .ok_or_else(|| anyhow::anyhow!("Cover timer overflow"))?;
                let now = Instant::now();
                if deadline <= now {
                    deadline = now.checked_add(exponential_gap(&mut self.timing_rng, cover_pps)?)
                        .ok_or_else(|| anyhow::anyhow!("Cover timer overflow"))?;
                }
                if !wait_until(deadline, &shutdown) {
                    break;
                }
                match socket.send_with_flags(&self.packet, libc::MSG_DONTWAIT) {
                    Ok(n) if n == wire_len => {}
                    Ok(_) => return Err(anyhow::anyhow!("Incomplete cover datagram send")),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted
                        || e.raw_os_error() == Some(libc::ECONNREFUSED)
                        || e.raw_os_error() == Some(libc::ENOBUFS) => {
                    }
                    Err(_) if shutdown.load(Ordering::SeqCst) => break,
                    Err(e) => {
                        let msg = format!("Cover datagram send failed: {e}");
                        return Err(e).context(msg);
                    }
                }
            }
            Ok(())
        }
    }

    fn exponential_gap(rng: &mut ChaCha20Rng, cover_pps: f64) -> Result<Duration> {
        let u: f64 = Open01.sample(rng);
        Ok(Duration::try_from_secs_f64(-u.ln() / cover_pps)?)
    }

    fn wait_until(deadline: Instant, shutdown: &AtomicBool) -> bool {
        loop {
            if shutdown.load(Ordering::SeqCst) {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return !shutdown.load(Ordering::SeqCst);
            }
            thread::park_timeout(remaining);
        }
    }
}

#[cfg(not(target_os = "qnx"))]
pub fn configure_interface(iface: &str, local_ip: &str, peer_ip: &str) -> Result<()> {
    let status1 = Command::new("ip")
        .args(&["addr", "add", &format!("{}/30", local_ip), "peer", peer_ip, "dev", iface])
        .status()
        .context("Failed execution of ip addr allocation matrix")?;

    let _ = Command::new("sysctl")
        .args(&["-w", &format!("net.ipv6.conf.{}.disable_ipv6=1", iface)])
        .status();

    let status2 = Command::new("ip")
        .args(&["link", "set", "dev", iface, "up"])
        .status()
        .context("Failed network link activation sequence")?;

    if !status1.success() || !status2.success() {
        return Err(anyhow::anyhow!("Inter-process network link subsystem routing assignment reject."));
    }
    Ok(())
}

#[cfg(not(target_os = "qnx"))]
fn pin_host_route(host_ip: &str) -> Result<()> {
    let output = Command::new("ip")
        .args(&["-o", "route", "get", host_ip])
        .output()
        .context("Failed to query current route to server")?;
    if !output.status.success() {
        return Err(anyhow::anyhow!("Route lookup for {} failed", host_ip));
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut via: Option<&str> = None;
    let mut dev: Option<&str> = None;
    for pair in tokens.windows(2) {
        match pair[0] {
            "via" => via = Some(pair[1]),
            "dev" => dev = Some(pair[1]),
            _ => {}
        }
    }
    let dev = dev.ok_or_else(|| anyhow::anyhow!("Could not determine egress device for {}", host_ip))?;

    let target = format!("{}/32", host_ip);
    let mut args: Vec<&str> = vec!["route", "replace", &target];
    if let Some(gw) = via {
        args.push("via");
        args.push(gw);
    }
    args.push("dev");
    args.push(dev);

    let status = Command::new("ip")
        .args(&args)
        .status()
        .context("Failed to pin static server route")?;
    if !status.success() {
        return Err(anyhow::anyhow!("Static route pin for {} rejected", host_ip));
    }
    Ok(())
}

#[cfg(not(target_os = "qnx"))]
fn set_ipv4_forwarding(enabled: bool) -> Result<()> {
    let value = if enabled { "1" } else { "0" };
    let status = Command::new("sysctl")
        .args(&["-w", &format!("net.ipv4.ip_forward={}", value)])
        .status()
        .context("Failed to update net.ipv4.ip_forward")?;
    if !status.success() {
        return Err(anyhow::anyhow!("net.ipv4.ip_forward={} rejected", value));
    }
    Ok(())
}

#[cfg(not(target_os = "qnx"))]
fn arm_kill_switch() -> Result<()> {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let status = Command::new("ip")
            .args(&["route", "replace", "blackhole", prefix, "metric", "1000"])
            .status()
            .context("Failed to arm IPv4 kill switch")?;
        if !status.success() {
            return Err(anyhow::anyhow!("Kill switch route install ({}) rejected", prefix));
        }
    }

    for prefix in ["::/1", "8000::/1"] {
        let status = Command::new("ip")
            .args(&["-6", "route", "replace", "blackhole", prefix, "metric", "1000"])
            .status()
            .context("Failed to arm IPv6 kill switch")?;
        if !status.success() {
            return Err(anyhow::anyhow!("Kill switch route install ({}) rejected", prefix));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "qnx"))]
fn disarm_kill_switch() {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = Command::new("ip")
            .args(&["route", "del", "blackhole", prefix, "metric", "1000"])
            .status();
    }

    for prefix in ["::/1", "8000::/1"] {
        let _ = Command::new("ip")
            .args(&["-6", "route", "del", "blackhole", prefix, "metric", "1000"])
            .status();
    }
}

#[cfg(not(target_os = "qnx"))]
fn set_default_via_tunnel(iface: &str, peer_tunnel_ip: &str) -> Result<()> {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let status = Command::new("ip")
            .args(&["route", "replace", prefix, "via", peer_tunnel_ip, "dev", iface, "metric", "50"])
            .status()
            .context("Failed to install tunnel default route")?;
        if !status.success() {
            return Err(anyhow::anyhow!("Default route install ({}) rejected", prefix));
        }
    }
    Ok(())
}

#[inline]
fn log_timestamp() -> u64 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(n) => n.as_secs(),
        Err(_) => 0,
    }
}

#[cfg(target_os = "android")]
#[link(name = "log")]
extern "C" {
    fn __android_log_write(
        prio: libc::c_int,
        tag: *const libc::c_char,
        text: *const libc::c_char,
    ) -> libc::c_int;
}

#[cfg(target_os = "android")]
#[inline]
fn log_message(msg: &str) {
    use std::ffi::CString;
    const ANDROID_LOG_INFO: libc::c_int = 4;
    let formatted = format!("[{}] {}", log_timestamp(), msg);
    if let Ok(c_msg) = CString::new(formatted) {
        unsafe {
            __android_log_write(
                ANDROID_LOG_INFO,
                b"QNyxNative\0".as_ptr() as *const libc::c_char,
                c_msg.as_ptr(),
            );
        }
    }
}

#[cfg(not(target_os = "android"))]
#[inline]
fn log_message(msg: &str) {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let formatted = format!("[{}] {}\n", log_timestamp(), msg);
    let path = LOG_PATH.get().map(|p| p.as_path()).unwrap_or(std::path::Path::new(DEFAULT_LOG_PATH));
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).mode(0o600).open(path) {
        let _ = file.write_all(formatted.as_bytes());
    } else {
        print!("[LOG_ERR] {}", formatted);
    }
}

#[cfg(not(target_os = "android"))]
fn print_help() {
    println!(
        "QNyx Transport v{}\n\
        Usage:\n  \
          qnyx [config.toml]         Run the daemon (default config: /etc/qnyx/qnyx.conf).\n  \
                                     Tunnels are configured over the QCtrl board, not the command line.\n  \
          qnyx keygen <directory>    Write a new ML-DSA-87 identity (qnyx.priv / qnyx.pub) into <directory>.\n  \
          qnyx sign <priv> <pub> <daemon-pubkey-b64> <doc.json>\n  \
                                     Print the signed envelope to post to the board for that daemon.\n  \
          qnyx -h | --help           Show this help.",
        env!("CARGO_PKG_VERSION")
    );
}

fn interruptible_sleep(total_secs: u64, shutdown: &AtomicBool) -> bool {
    for _ in 0..total_secs {
        if shutdown.load(Ordering::SeqCst) {
            return false;
        }
        thread::sleep(Duration::from_secs(1));
    }
    !shutdown.load(Ordering::SeqCst)
}

struct Link {
    shutdown: Arc<AtomicBool>,
    sock: Arc<UdpSocket>,
    handles: Vec<thread::JoinHandle<()>>,
    disconnect_recv: Receiver<()>,
}

struct Session {
    net_id: u8,
    iface: String,
    tun_fd: RawFd,
    keys: Arc<KeyState>,
    data_port: u16,
    peer: String,
    kex_peer: String,
    link: Link,
    since: Instant,
    key_id: String,
}

type SessionMap = Arc<Mutex<std::collections::HashMap<u8, Session>>>;

type PendingSet = Arc<Mutex<HashSet<u8>>>;

#[cfg(not(target_os = "qnx"))]
fn teardown_link(link: Link, tun_fd: RawFd, iface: Option<&str>) {
    link.shutdown.store(true, Ordering::SeqCst);
    for handle in &link.handles {
        handle.thread().unpark();
    }
    unsafe {
        libc::shutdown(link.sock.as_raw_fd(), libc::SHUT_RDWR);
    }
    for h in link.handles {
        let _ = h.join();
    }
    thread::sleep(TEARDOWN_GRACE);
    drop(link.sock);
    unsafe {
        libc::close(tun_fd);
    }
    if let Some(ifname) = iface {
        let _ = Command::new("ip").args(&["link", "delete", "dev", ifname]).status();
    }
}

#[cfg(target_os = "android")]
pub(crate) fn teardown_link_keep_fd(link: Link) {
    link.shutdown.store(true, Ordering::SeqCst);
    for handle in &link.handles {
        handle.thread().unpark();
    }
    unsafe {
        libc::shutdown(link.sock.as_raw_fd(), libc::SHUT_RDWR);
    }
    for h in link.handles {
        let _ = h.join();
    }
    thread::sleep(TEARDOWN_GRACE);
    drop(link.sock);
}

fn teardown_session(sess: Session) {
    let net_id = sess.net_id;
    let iface = sess.iface.clone();
    teardown_link(sess.link, sess.tun_fd, Some(&iface));
    log_message(&format!("[*] Released net_id {}", net_id));
}

#[derive(Debug, PartialEq, Eq)]
enum WatchdogAction {
    Nothing,
    RequestRekey,
    Close,
}

fn watchdog_step(age: keystate::KeyAge, last_request: &mut Option<Instant>, now: Instant) -> WatchdogAction {
    match age {
        keystate::KeyAge::Fresh => {
            *last_request = None;
            WatchdogAction::Nothing
        }
        keystate::KeyAge::RekeyDue => {
            if last_request.map_or(true, |t| now.saturating_duration_since(t) >= REKEY_RETRY) {
                *last_request = Some(now);
                WatchdogAction::RequestRekey
            } else {
                WatchdogAction::Nothing
            }
        }
        keystate::KeyAge::Expired => WatchdogAction::Close,
    }
}

fn frame_authenticates(keys: &KeyState, data: &[u8]) -> bool {
    use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes256Gcm, Nonce, Tag};
    const NONCE: usize = 12;
    const TAG: usize = 16;
    if data.len() < NONCE + TAG {
        return false;
    }
    let q = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        / 100;
    let (cur, prev) = keys.usable_keys();
    let tag_at = data.len() - TAG;
    for k in cur.map(|(k, _)| k).into_iter().chain(prev.map(|(k, _)| k)) {
        let dir = crate::pqcrypto::derive_dir_key(&k, true);
        let Ok(cipher) = Aes256Gcm::new_from_slice(&dir[..]) else { continue };
        for qq in [q, q.wrapping_sub(1), q.wrapping_add(1)] {
            let mut buf = data[NONCE..tag_at].to_vec();
            if cipher
                .decrypt_in_place_detached(Nonce::from_slice(&data[..NONCE]), &qq.to_le_bytes(), &mut buf, Tag::from_slice(&data[tag_at..]))
                .is_ok()
            {
                return true;
            }
        }
    }
    false
}

fn discover_peer_endpoint(
    sock: &UdpSocket,
    expected_ip: &str,
    keys: &KeyState,
    deadline: Duration,
    abort: Option<&AtomicBool>,
) -> Result<SocketAddr> {
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| anyhow::anyhow!("Could not set discovery read timeout: {}", e))?;

    let started = Instant::now();
    let mut scratch = vec![0u8; 65536];

    let outcome = loop {
        if abort.map_or(false, |a| a.load(Ordering::SeqCst)) {
            break Err(anyhow::anyhow!("superseded by a newer handshake from the same identity"));
        }
        if started.elapsed() >= deadline {
            break Err(anyhow::anyhow!(
                "No data packet from {} within {}s; peer never opened the return path",
                expected_ip,
                deadline.as_secs()
            ));
        }

        match sock.peek_from(&mut scratch) {
            Ok((n, src)) => {
                if src.ip().to_string() == expected_ip && frame_authenticates(keys, &scratch[..n.min(scratch.len())]) {
                    break Ok(src);
                }
                let _ = sock.recv_from(&mut scratch);
                log_message(&format!(
                    "[-] Discarding unauthenticated data packet from {} (expected an authenticated frame from {})",
                    src, expected_ip
                ));
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => break Err(anyhow::anyhow!("Peek failed during peer discovery: {}", e)),
        }
    };

    let _ = sock.set_read_timeout(None);
    outcome
}

fn handle_connection(
    tun_fd: RawFd,
    keys: Arc<KeyState>,
    d_port: u16,
    remote_ip: String,
    is_client: bool,
    rekey_tx: Option<Sender<()>>,
    peer_tunnel_ip: String,
    bucket_size: u16,
) -> Result<Link> {
    handle_connection_abortable(tun_fd, keys, d_port, remote_ip, is_client, rekey_tx, peer_tunnel_ip, bucket_size, None)
}

fn handle_connection_abortable(
    tun_fd: RawFd,
    keys: Arc<KeyState>,
    d_port: u16,
    remote_ip: String,
    is_client: bool,
    rekey_tx: Option<Sender<()>>,
    peer_tunnel_ip: String,
    bucket_size: u16,
    abort: Option<&AtomicBool>,
) -> Result<Link> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| anyhow::anyhow!("Failed to create raw socket: {}", e))?;

    let address: SocketAddr = format!("0.0.0.0:{}", d_port)
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid bind address format: {}", e))?;

    socket.bind(&address.into())
        .map_err(|e| anyhow::anyhow!("Bind failed to {}: {}", d_port, e))?;

    #[cfg(target_os = "android")]
    if !crate::android_jni::protect_fd(socket.as_raw_fd()) {
        return Err(anyhow::anyhow!("VpnService.protect() rejected data socket"));
    }

    let std_socket: UdpSocket = socket.into();

    if is_client {
        std_socket.connect(format!("{}:{}", remote_ip, d_port))
            .map_err(|e| anyhow::anyhow!("Connect failed to {}:{} -> {}", remote_ip, d_port, e))?;
        log_message(&format!(
            "[+] Secure tunnel established: {} -> {}:{}", d_port, remote_ip, d_port
        ));
    } else {
        let peer_addr = discover_peer_endpoint(&std_socket, &remote_ip, &keys, PEER_DISCOVERY_TIMEOUT, abort)?;
        std_socket.connect(peer_addr)
            .map_err(|e| anyhow::anyhow!("Connect failed to {} -> {}", peer_addr, e))?;
        if peer_addr.port() != d_port {
            log_message(&format!(
                "[*] Peer is NATed: negotiated data_port {} but datagrams arrive from {}",
                d_port, peer_addr.port()
            ));
        }
        log_message(&format!("[+] Secure tunnel established: {} -> {}", d_port, peer_addr));
    }

    let shared_socket = Arc::new(std_socket);

    let shutdown = Arc::new(AtomicBool::new(false));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(5);

    let sock_tx = shared_socket.clone();
    let sock_rx = shared_socket.clone();
    let (tx_payload_send, tx_payload_recv) = bounded::<TxPayload>(1000);
    let (disconnect_send, disconnect_recv) = bounded::<()>(1);

    if let Some(cover) = poisson_cover::Worker::for_padding(bucket_size)? {
        log_message(&format!(
            "[+] Poisson cover active: private rate {:.1} pps, {} B frames",
            cover.cover_pps(), cover.wire_len()
        ));
        let cover_socket = shared_socket.clone();
        let cover_shutdown = shutdown.clone();
        let cover_disconnect = disconnect_send.clone();
        handles.push(thread::Builder::new().name("qnyx-cover".into()).spawn(move || {
            if let Err(e) = cover.run(cover_socket, cover_shutdown.clone()) {
                if !cover_shutdown.swap(true, Ordering::SeqCst) {
                    log_message(&format!("[-] Poisson cover worker failed: {}", e));
                    let _ = cover_disconnect.try_send(());
                }
            }
        }).context("Could not start Poisson cover worker")?);
    }

    let hb_shutdown = shutdown.clone();
    handles.push(thread::spawn(move || {
        if is_client && tx_payload_send.send(TxPayload::Heartbeat).is_err() {
            return;
        }
        loop {
            if !interruptible_sleep(HEARTBEAT_SECS, &hb_shutdown) {
                break;
            }
            if tx_payload_send.send(TxPayload::Heartbeat).is_err() {
                break;
            }
        }
    }));

    if !is_client {
        let trigger_keys = keys.clone();
        let rk_shutdown = shutdown.clone();
        handles.push(thread::spawn(move || {
            if let Ok(outbound_socket) = UdpSocket::bind("0.0.0.0:0") {
                let target_addr = format!("{}:1234", peer_tunnel_ip);
                loop {
                    if !interruptible_sleep(1, &rk_shutdown) {
                        break;
                    }
                    if !trigger_keys.take_rekey_request() {
                        continue;
                    }
                    log_message("[*] Rekey requested (key age or frame budget); sending rekey trigger");
                    let current_key = trigger_keys.current();
                    let tag = Sha512::digest(&current_key[..]);

                    let mut payload = Vec::new();
                    payload.extend_from_slice(b"QNYX_REKEY_SIG");
                    payload.extend_from_slice(&tag);

                    let _ = outbound_socket.send_to(&payload, &target_addr);
                }
            }
        }));
    }

    let wd_keys = keys.clone();
    let wd_shutdown = shutdown.clone();
    let wd_disconnect = disconnect_send.clone();
    handles.push(thread::spawn(move || {
        let mut last_request: Option<Instant> = None;
        loop {
            if !interruptible_sleep(1, &wd_shutdown) {
                break;
            }
            match watchdog_step(wd_keys.age_status(), &mut last_request, Instant::now()) {
                WatchdogAction::Nothing => {}
                WatchdogAction::RequestRekey => {
                    log_message("[*] Session key reached its rekey age; requesting rekey");
                    wd_keys.request_rekey();
                }
                WatchdogAction::Close => {
                    log_message("[!] Session key reached its 450 s maximum lifetime without a completed rekey; closing link");
                    wd_shutdown.store(true, Ordering::SeqCst);
                    let _ = wd_disconnect.try_send(());
                    break;
                }
            }
        }
    }));

    let tx_keys = keys.clone();
    let tx_shutdown = shutdown.clone();
    let tx_disconnect = disconnect_send.clone();
    handles.push(thread::spawn(move || {
        let _ = tx(tun_fd, sock_tx, tx_keys, tx_shutdown, tx_payload_recv, bucket_size, is_client, tx_disconnect);
    }));

    let rx_keys = keys;
    let rx_shutdown = shutdown.clone();
    handles.push(thread::spawn(move || {
        let _ = rx(tun_fd, sock_rx, rx_keys, rx_shutdown, disconnect_send, rekey_tx, bucket_size, is_client);
    }));

    Ok(Link {
        shutdown,
        sock: shared_socket,
        handles,
        disconnect_recv,
    })
}

fn allocate_tun(
    mtu_size: u16,
) -> Option<(RawFd, String)> {
    for n in 0..255 {
        let candidate = format!("qnx{}", n);
        if let Ok(fd) = create_tun(&candidate) {
            if set_mtu(&candidate, mtu_size).is_ok() {
                return Some((fd, candidate));
            }
            unsafe {
                libc::close(fd);
            }
        }
    }
    None
}

struct KexSlot {
    global: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, u32>>>,
    ip: IpAddr,
}

impl KexSlot {
    fn acquire(
        global: &Arc<AtomicUsize>,
        per_ip: &Arc<Mutex<HashMap<IpAddr, u32>>>,
        ip: IpAddr,
    ) -> Option<KexSlot> {
        {
            let mut map = per_ip.lock().unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(ip).or_insert(0);
            if *entry >= MAX_INFLIGHT_KEX_PER_IP {
                return None;
            }
            *entry += 1;
        }
        if global.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT_KEX {
            global.fetch_sub(1, Ordering::SeqCst);
            let mut map = per_ip.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = map.get_mut(&ip) {
                *c -= 1;
                if *c == 0 { map.remove(&ip); }
            }
            return None;
        }
        Some(KexSlot { global: global.clone(), per_ip: per_ip.clone(), ip })
    }
}

impl Drop for KexSlot {
    fn drop(&mut self) {
        self.global.fetch_sub(1, Ordering::SeqCst);
        let mut map = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = map.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 { map.remove(&self.ip); }
        }
    }
}

#[cfg(not(target_os = "android"))]
fn keygen(path: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let (sk, pk) = ml_dsa_generator().map_err(|e| anyhow::anyhow!("{:?}", e))?;
    let sk = Zeroizing::new(sk);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(format!("{}/qnyx.priv", path))?;
    f.write_all(&sk[..])?;
    fs::write(format!("{}/qnyx.pub", path), pk)?;
    println!("Keys written to {}", path);
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub fn run() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    if let Some(e) = installer::embedded()? {
        return installer::run(e, &args);
    }
    match args.first().map(String::as_str) {
        None => daemon::run(None),
        Some("-h") | Some("--help") => {
            print_help();
            Ok(())
        }
        Some("keygen") => keygen(args.get(1).context("usage: qnyx keygen <directory>")?),
        Some("sign") => {
            if args.len() != 5 {
                anyhow::bail!("usage: qnyx sign <controller.priv> <controller.pub> <target-daemon-pubkey-b64> <document.json>");
            }
            println!(
                "{}",
                daemon::sign_cli(
                    std::path::Path::new(&args[1]),
                    std::path::Path::new(&args[2]),
                    &args[3],
                    std::path::Path::new(&args[4]),
                )?
            );
            Ok(())
        }
        Some(flag) if flag.starts_with('-') => {
            print_help();
            Err(anyhow::anyhow!(
                "unknown option {flag}: tunnels are no longer configured with CLI flags; \
                 send a document over the QCtrl board"
            ))
        }
        Some(path) => daemon::run(Some(std::path::PathBuf::from(path))),
    }
}
#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes256Gcm, Nonce};

    fn frame(master: &[u8; 32], c2s: bool, quantum_offset: i64) -> Vec<u8> {
        let dir = crate::pqcrypto::derive_dir_key(master, c2s);
        let q = (SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 100) as i64 + quantum_offset;
        let nonce = [7u8; 12];
        let mut body = b"heartbeat-ish payload".to_vec();
        let tag = Aes256Gcm::new_from_slice(&dir[..]).unwrap()
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &(q as u64).to_le_bytes(), &mut body).unwrap();
        let mut f = nonce.to_vec();
        f.extend_from_slice(&body);
        f.extend_from_slice(&tag);
        f
    }

    #[test]
    fn watchdog_requests_rekey_from_300s_and_closes_at_450s() {
        use crate::keystate::{KeyAge, KeyState};
        let t0 = Instant::now();
        let ks = KeyState::new_at([1u8; 32], t0);
        let mut last = None;
        assert_eq!(watchdog_step(ks.age_status_at(t0 + Duration::from_secs(10)), &mut last, t0), WatchdogAction::Nothing);
        let t = t0 + Duration::from_secs(300);
        assert_eq!(watchdog_step(ks.age_status_at(t), &mut last, t), WatchdogAction::RequestRekey);
        assert_eq!(watchdog_step(ks.age_status_at(t), &mut last, t + Duration::from_secs(5)), WatchdogAction::Nothing);
        assert_eq!(watchdog_step(ks.age_status_at(t), &mut last, t + Duration::from_secs(10)), WatchdogAction::RequestRekey);
        assert_eq!(watchdog_step(KeyAge::Expired, &mut last, t0 + Duration::from_secs(450)), WatchdogAction::Close);
        assert_eq!(ks.age_status_at(t0 + Duration::from_secs(450)), KeyAge::Expired);
        ks.rotate_at([2u8; 32], true, t0 + Duration::from_secs(320));
        assert_eq!(watchdog_step(ks.age_status_at(t0 + Duration::from_secs(321)), &mut last, t0), WatchdogAction::Nothing);
    }

    #[test]
    fn only_frames_under_the_session_c2s_key_fix_the_return_path() {
        let master = [9u8; 32];
        let keys = KeyState::new(master);
        assert!(frame_authenticates(&keys, &frame(&master, true, 0)));
        assert!(frame_authenticates(&keys, &frame(&master, true, -1)));
        assert!(!frame_authenticates(&keys, &frame(&master, false, 0)), "server-to-client key must not count");
        assert!(!frame_authenticates(&keys, &frame(&[1u8; 32], true, 0)), "another session's key must not count");
        assert!(!frame_authenticates(&keys, &frame(&master, true, 5)), "far-off quantum must not count");
        assert!(!frame_authenticates(&keys, b"spoofed one-byte-ish datagram"));
    }
}
