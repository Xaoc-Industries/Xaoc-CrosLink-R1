use libc::{open, socket, close, ioctl, fcntl, F_GETFL, F_SETFL, O_NONBLOCK, O_RDWR, AF_INET, SOCK_DGRAM};
use std::os::fd::RawFd;
use crate::log_message;

const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x400454ca;
const SIOCSIFMTU: libc::c_ulong = 0x8922;
const IFNAMSIZ: usize = 16;

#[inline(always)]
fn copy_interface_name(dest: &mut [libc::c_char; IFNAMSIZ], src: &str) {
    let bytes = src.as_bytes();
    for (dst, src) in dest.iter_mut().zip(bytes.iter()).take(IFNAMSIZ - 1) {
        *dst = *src as libc::c_char;
    }
}

pub fn create_tun(iface_name: &str) -> Result<RawFd, &'static str> {
    let fd = unsafe { open(b"/dev/net/tun\0".as_ptr() as *const libc::c_char, O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err("Failed to open TUN device");
    }

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    if iface_name.is_empty() || iface_name.len() >= IFNAMSIZ || iface_name.as_bytes().contains(&0) {
        unsafe { close(fd) };
        return Err("Invalid TUN interface name");
    }
    copy_interface_name(&mut ifr.ifr_name, iface_name);
    ifr.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI
        | super::vnet::IFF_VNET_HDR | super::vnet::IFF_NAPI;

    if unsafe { ioctl(fd, TUNSETIFF, &mut ifr) } < 0 {
        unsafe { close(fd) };
        return Err("ioctl(TUNSETIFF) failed");
    }

    if super::vnet::enable(fd).is_err() {
        unsafe { close(fd) };
        return Err("Failed to enable TUN vnet checksum/TSO4 offloads");
    }

    unsafe {
        let flags = fcntl(fd, F_GETFL, 0);
        if flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
            close(fd);
            return Err("Failed to set TUN non-blocking");
        }
    }
    log_message(&format!("[+] TUN interface {} created (fd: {}, non-blocking, VNET_HDR, CSUM/TSO4/ECN, NAPI GRO)", iface_name, fd));

    Ok(fd)
}

pub fn set_mtu(iface_name: &str, mtu: u16) -> Result<(), &'static str> {
    let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err("Socket creation failed");
    }

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    copy_interface_name(&mut ifr.ifr_name, iface_name);
    ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;

    let res = unsafe { ioctl(sock, SIOCSIFMTU, &mut ifr) };
    unsafe { close(sock) };

    if res < 0 {
        return Err("Failed to set MTU");
    }
    Ok(())
}