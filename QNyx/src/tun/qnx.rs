use crate::log_message;
use crate::qnx::{cmd, net};
use std::io;
use std::os::fd::RawFd;
use std::sync::Mutex;

pub(crate) const HEADER_LEN: usize = 10; 
const IFNAMSIZ: usize = 16;
const TUNSIFHEAD: u32 = 0x8004_7460; 

#[derive(Clone, Copy, Debug)]
pub(crate) struct Device {
    pub vnet: bool,
    pub mtu: usize,
}

struct Entry {
    fd: RawFd,
    name: String,
    mtu: Option<usize>,
}

static REGISTRY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

fn registry() -> std::sync::MutexGuard<'static, Vec<Entry>> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

impl Device {
    
    
    pub(crate) fn inspect(fd: RawFd) -> io::Result<Self> {
        let mtu = registry().iter().find(|e| e.fd == fd).and_then(|e| e.mtu);
        match mtu {
            Some(m) if (68..=65535).contains(&m) => Ok(Self { vnet: false, mtu: m }),
            Some(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN MTU")),
            None => Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU not configured")),
        }
    }
}


pub(crate) mod vnet {
    pub(crate) use super::{Device, HEADER_LEN};
}


fn unit_of(iface_name: &str) -> Option<u16> {
    let n = iface_name.strip_prefix("qnx")?;
    if n.is_empty() || n.len() > 3 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

fn set_nonblocking(fd: RawFd) -> bool {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
    }
}

pub fn create_tun(iface_name: &str) -> Result<RawFd, &'static str> {
    if iface_name.is_empty() || iface_name.len() >= IFNAMSIZ || iface_name.as_bytes().contains(&0) {
        return Err("Invalid TUN interface name");
    }
    let unit = unit_of(iface_name).ok_or("Invalid TUN interface name")?;
    let native = format!("tun{unit}");
    let dev = format!("/dev/{native}\0");

    
    if let Err(msg) = cmd::run("ifconfig", &[&native, "create"]) {
        log_message(&format!("[i] TUN {}: {}", iface_name, msg));
        return Err("Failed to create TUN interface");
    }

    let fd = unsafe { libc::open(dev.as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        log_message(&format!("[-] open({}) failed: {}", &dev[..dev.len() - 1], io::Error::last_os_error()));
        net::destroy_interface(&native);
        return Err("Failed to open TUN device");
    }

    
    
    
    let zero: libc::c_int = 0;
    if unsafe { libc::ioctl(fd, TUNSIFHEAD as _, &zero) } < 0 {
        log_message(&format!("[i] TUNSIFHEAD(0) not accepted on {}: {} (assuming default raw-IP mode)", native, io::Error::last_os_error()));
    }

    if !set_nonblocking(fd) {
        unsafe { libc::close(fd) };
        net::destroy_interface(&native);
        return Err("Failed to set TUN non-blocking");
    }

    if let Err(msg) = cmd::run("ifconfig", &[&native, "name", iface_name]) {
        log_message(&format!("[-] TUN rename: {}", msg));
        unsafe { libc::close(fd) };
        net::destroy_interface(&native);
        return Err("Failed to name TUN interface");
    }

    {
        let mut reg = registry();
        reg.retain(|e| e.fd != fd);
        reg.push(Entry { fd, name: iface_name.to_string(), mtu: None });
    }
    log_message(&format!("[+] TUN interface {} created ({}, fd: {}, non-blocking, raw IP, no offloads)", iface_name, native, fd));
    Ok(fd)
}



pub fn set_mtu(iface_name: &str, mtu: u16) -> Result<(), &'static str> {
    if cmd::run("ifconfig", &[iface_name, "mtu", &mtu.to_string()]).is_err() {
        net::destroy_interface(iface_name);
        return Err("Failed to set MTU");
    }
    for e in registry().iter_mut().filter(|e| e.name == iface_name) {
        e.mtu = Some(mtu as usize);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_register(fd: RawFd, name: &str, mtu: usize) {
    let mut reg = registry();
    reg.retain(|e| e.fd != fd);
    reg.push(Entry { fd, name: name.to_string(), mtu: Some(mtu) });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_parsing() {
        assert_eq!(unit_of("qnx0"), Some(0));
        assert_eq!(unit_of("qnx254"), Some(254));
        for bad in ["qnx", "qnxa", "qnx1a", "tun0", "qnx1234", "", "qnx-1"] {
            assert_eq!(unit_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn inspect_is_plain_tun_with_recorded_mtu() {
        assert!(Device::inspect(9999).is_err());
        test_register(9999, "qnx9", 1400);
        let d = Device::inspect(9999).unwrap();
        assert!(!d.vnet);
        assert_eq!(d.mtu, 1400);
    }

    #[test]
    fn rejects_bad_names_before_touching_the_system() {
        assert_eq!(create_tun("eth0").unwrap_err(), "Invalid TUN interface name");
        assert_eq!(create_tun("").unwrap_err(), "Invalid TUN interface name");
        assert_eq!(create_tun("qnx0123456789abcdef").unwrap_err(), "Invalid TUN interface name");
    }
}
