use std::io;
use std::os::fd::RawFd;

pub(crate) const HEADER_LEN: usize = 10;
pub(crate) const IFF_VNET_HDR: i16 = 0x4000;
pub(crate) const IFF_NAPI: i16 = 0x0010;
const TUNGETIFF: libc::c_ulong = 0x800454d2;
const TUNSETVNETHDRSZ: libc::c_ulong = 0x400454d8;
const TUNGETVNETHDRSZ: libc::c_ulong = 0x800454d7;
const TUNSETVNETLE: libc::c_ulong = 0x400454dc;
const TUNGETVNETLE: libc::c_ulong = 0x800454dd;
const TUNSETOFFLOAD: libc::c_ulong = 0x400454d0;

pub(crate) fn enable(fd: RawFd) -> io::Result<()> {
    let size = HEADER_LEN as libc::c_int;
    let le: libc::c_int = 1;
    unsafe {
        if libc::ioctl(fd, TUNSETVNETHDRSZ as _, &size) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(fd, TUNSETVNETLE as _, &le) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(fd, TUNSETOFFLOAD as _, 0x0bu32 as libc::c_ulong) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Device {
    pub vnet: bool,
    pub mtu: usize,
}

impl Device {
    pub(crate) fn inspect(fd: RawFd) -> io::Result<Self> {
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, TUNGETIFF as _, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = unsafe { ifr.ifr_ifru.ifru_flags };
        if flags & 0x0001 == 0 || flags & 0x1000 == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN requires IFF_TUN | IFF_NO_PI"));
        }
        let vnet = flags & IFF_VNET_HDR != 0;
        if vnet {
            let mut size: libc::c_int = 0;
            let mut le: libc::c_int = 0;
            if unsafe { libc::ioctl(fd, TUNGETVNETHDRSZ as _, &mut size) } < 0
                || size != HEADER_LEN as libc::c_int
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN vnet header must be 10 bytes"));
            }
            if unsafe { libc::ioctl(fd, TUNGETVNETLE as _, &mut le) } < 0
                || (le == 0 && cfg!(target_endian = "big"))
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN vnet header must be little endian"));
            }
        }
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if sock < 0 { return Err(io::Error::last_os_error()); }
        let result = unsafe { libc::ioctl(sock, 0x8921 as _, &mut ifr) };
        let error = io::Error::last_os_error();
        unsafe { libc::close(sock); }
        if result < 0 { return Err(error); }
        let mtu = unsafe { ifr.ifr_ifru.ifru_mtu };
        if !(68..=65535).contains(&mtu) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN MTU"));
        }
        Ok(Self { vnet, mtu: mtu as usize })
    }
}