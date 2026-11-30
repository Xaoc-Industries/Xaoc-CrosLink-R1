use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use crate::log_message;

static TUN_FD: AtomicI32 = AtomicI32::new(-1);

pub fn provide_tun_fd(fd: RawFd) {
    let prev = TUN_FD.swap(fd, Ordering::SeqCst);
    if prev >= 0 {
        log_message(&format!(
            "[!] provide_tun_fd: overwriting unconsumed fd {} with {}", prev, fd));
    }
}

pub fn create_tun(iface_name: &str) -> Result<RawFd, &'static str> {
    let fd = TUN_FD.swap(-1, Ordering::SeqCst); 
    if fd < 0 {
        return Err("TUN fd not provided by VpnService");
    }

    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err("Failed to set adopted TUN non-blocking");
        }
    }
    log_message(&format!(
        "[+] TUN interface {} adopted from VpnService (fd: {}, non-blocking)", iface_name, fd));
    Ok(fd)
}

pub fn set_mtu(_iface_name: &str, mtu: u16) -> Result<(), &'static str> {
    log_message(&format!(
        "[i] set_mtu({}) is a no-op on Android; MTU is applied on the VpnService.Builder",
        mtu));
    Ok(())
}