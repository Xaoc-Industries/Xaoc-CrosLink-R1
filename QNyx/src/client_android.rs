use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use crossbeam::channel::{bounded, RecvTimeoutError};
use zeroize::{Zeroize, Zeroizing};

use crate::pqcrypto::ml_kem_client;
use crate::keystate::KeyState;
use crate::tun::create_tun;
use crate::log_message;
use crate::android_jni::{reset_stop, should_stop, stoppable_sleep};
use crate::{handle_connection, teardown_link_keep_fd};

const STOP_POLL: Duration = Duration::from_millis(500);

pub struct ClientCtx {
    pub peer_ip: String,
    pub key_port: u16,
    pub data_port: u16,
    pub mtu_size: u16,
    pub bucket_active: bool,
    pub bucket_size: u16,
    pub cert: Vec<u8>,
    pub srv_pub: Vec<u8>,
    pub established_addr: String,
    pub bootstrap: Option<HandshakeOutcome>,
}

impl Drop for ClientCtx {
    fn drop(&mut self) {
        self.cert.zeroize();
    }
}

pub struct HandshakeOutcome {
    pub net_id: u8,
    pub svr_id: u8,
    pub data_key: [u8; 32],
}

impl Drop for HandshakeOutcome {
    fn drop(&mut self) {
        self.data_key.zeroize();
    }
}

impl HandshakeOutcome {
    fn tunnel_addr(&self) -> String {
        format!("10.{}.{}.2", self.svr_id, self.net_id)
    }
    fn peer_addr(&self) -> String {
        format!("10.{}.{}.1", self.svr_id, self.net_id)
    }
}

static CTX_SLOT: Mutex<Option<ClientCtx>> = Mutex::new(None);

pub enum LoopExit {
    AddressChanged(String),
    Fatal(String),
}

pub fn handshake(mut ctx: ClientCtx) -> Result<String, String> {
    reset_stop();

    let cert = Zeroizing::new(ctx.cert.clone());
    let res = ml_kem_client(
        &ctx.peer_ip,
        ctx.key_port,
        ctx.data_port,
        ctx.mtu_size,
        &cert,
        &ctx.srv_pub[..],
        ctx.bucket_active,
        0,
    )
    .map_err(|e| format!("bootstrap KEX failed: {}", e))?;

    let outcome = HandshakeOutcome {
        net_id: res.net_id,
        svr_id: res.svr_id,
        data_key: *res.data_key,
    };
    let addr = outcome.tunnel_addr();
    ctx.established_addr = addr.clone();
    ctx.bootstrap = Some(outcome);

    *CTX_SLOT.lock().unwrap_or_else(|e| e.into_inner()) = Some(ctx);
    log_message(&format!("[+] Bootstrap KEX complete; sticky address {}", addr));
    Ok(addr)
}

pub fn run_client_loop(tun_fd: RawFd) -> LoopExit {
    crate::tun::provide_tun_fd(tun_fd);
    let adopted = match create_tun("qnx-android") {
        Ok(fd) => fd,
        Err(e) => return LoopExit::Fatal(format!("adopt fd: {}", e)),
    };

    let mut ctx = match CTX_SLOT.lock().unwrap_or_else(|e| e.into_inner()).take() {
        Some(c) => c,
        None => return LoopExit::Fatal("no handshake context staged".into()),
    };

    let mut kex_backoff_secs: u64 = 5;
    let mut current = ctx.bootstrap.take();

    loop {
        if should_stop() {
            return LoopExit::Fatal("stopped".into());
        }

        let mut outcome = match current.take() {
            Some(o) => o,
            None => loop {
                if should_stop() {
                    return LoopExit::Fatal("stopped".into());
                }
                let cert = Zeroizing::new(ctx.cert.clone());
                match ml_kem_client(
                    &ctx.peer_ip, ctx.key_port, ctx.data_port, ctx.mtu_size,
                    &cert, &ctx.srv_pub[..], ctx.bucket_active, 0
                ) {
                    Ok(res) => {
                        kex_backoff_secs = 5;
                        break HandshakeOutcome {
                            net_id: res.net_id, svr_id: res.svr_id, data_key: *res.data_key,
                        };
                    }
                    Err(e) => {
                        let jitter = fastrand_jitter_ms();
                        log_message(&format!(
                            "[-] KEX Failed for {}: {}. Retrying in {}s...",
                            ctx.peer_ip, e, kex_backoff_secs
                        ));
                        if !stoppable_sleep(Duration::from_secs(kex_backoff_secs)
                            + Duration::from_millis(jitter))
                        {
                            return LoopExit::Fatal("stopped".into());
                        }
                        kex_backoff_secs = (kex_backoff_secs * 2).min(300);
                    }
                }
            },
        };

        let new_addr = outcome.tunnel_addr();
        if new_addr != ctx.established_addr {
            outcome.data_key.zeroize();
            log_message(&format!(
                "[!] Assigned address {} != established {}; requesting re-establish",
                new_addr, ctx.established_addr
            ));
            ctx.established_addr = new_addr.clone();
            *CTX_SLOT.lock().unwrap_or_else(|e| e.into_inner()) = Some(ctx);
            return LoopExit::AddressChanged(new_addr);
        }

        let peer_tunnel_ip = outcome.peer_addr();
        let keys = Arc::new(KeyState::new(outcome.data_key));
        outcome.data_key.zeroize();

        let (rekey_tx, rekey_rx) = bounded::<()>(1);
        {
            let rot_keys = keys.clone();
            let peer_ip = ctx.peer_ip.clone();
            let key_port = ctx.key_port;
            let data_port = ctx.data_port;
            let mtu_size = ctx.mtu_size;
            let bucket_active = ctx.bucket_active;
            let cert = Zeroizing::new(ctx.cert.clone());
            let srv_pub = ctx.srv_pub.clone();
            thread::spawn(move || {
                while rekey_rx.recv().is_ok() {
                    if should_stop() { break; }
                    match ml_kem_client(&peer_ip, key_port, data_port, mtu_size,
                                        &cert, &srv_pub, bucket_active, 1) {
                        Ok(mut r) => {
                            rot_keys.rotate(*r.data_key, true);
                            r.data_key.zeroize();
                            rot_keys.end_rekey(true);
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

        match handle_connection(
            adopted, keys, ctx.data_port, ctx.peer_ip.clone(),
            true, Some(rekey_tx), peer_tunnel_ip, ctx.bucket_size,
        ) {
            Ok(link) => {
                let stopped = loop {
                    match link.disconnect_recv.recv_timeout(STOP_POLL) {
                        Ok(()) => break false,
                        Err(RecvTimeoutError::Disconnected) => break false,
                        Err(RecvTimeoutError::Timeout) => {
                            if should_stop() { break true; }
                        }
                    }
                };

                if stopped {
                    log_message("[*] Disconnect requested; tearing down session");
                    teardown_link_keep_fd(link);
                    return LoopExit::Fatal("stopped".into());
                }

                log_message(&format!(
                    "[!] Connection terminated for peer {}. Reconnecting...", ctx.peer_ip));
                teardown_link_keep_fd(link);
            }
            Err(e) => {
                log_message(&format!("[-] Worker dispatch error: {}. Reconnecting...", e));
            }
        }

        if !stoppable_sleep(Duration::from_secs(2)) {
            return LoopExit::Fatal("stopped".into());
        }
    }
}

#[inline]
fn fastrand_jitter_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0)
        as u64) % 2000
}