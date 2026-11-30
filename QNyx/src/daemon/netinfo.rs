use super::spec::Cidr;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::CStr,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub fn is_qnx(name: &str) -> bool {
    name.strip_prefix("qnx").map_or(false, |n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

struct RawAddr {
    name: String,
    ip: IpAddr,
    prefix: u8,
}

unsafe fn sock_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    match (*sa).sa_family as i32 {
        libc::AF_INET => {
            let s = &*(sa as *const libc::sockaddr_in);
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(s.sin_addr.s_addr))))
        }
        libc::AF_INET6 => {
            let s = &*(sa as *const libc::sockaddr_in6);
            Some(IpAddr::V6(Ipv6Addr::from(s.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

fn mask_bits(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(a) => u32::from(a).count_ones() as u8,
        IpAddr::V6(a) => a.octets().iter().map(|o| o.count_ones() as u8).sum(),
    }
}

fn raw_addrs() -> Vec<RawAddr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        let e = unsafe { &*cur };
        cur = e.ifa_next;
        let Some(ip) = (unsafe { sock_ip(e.ifa_addr) }) else { continue };
        let prefix = unsafe { sock_ip(e.ifa_netmask) }.map_or(if ip.is_ipv4() { 32 } else { 128 }, mask_bits);
        let name = unsafe { CStr::from_ptr(e.ifa_name) }.to_string_lossy().into_owned();
        out.push(RawAddr { name, ip, prefix });
    }
    unsafe { libc::freeifaddrs(head) };
    out
}

fn sys(name: &str, file: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{name}/{file}")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

struct Iface {
    state: Option<String>,
    mtu: Option<u32>,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

fn collect() -> BTreeMap<String, Iface> {
    let mut m: BTreeMap<String, Iface> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if !is_qnx(&n) {
                m.insert(n, Iface { state: None, mtu: None, ipv4: vec![], ipv6: vec![] });
            }
        }
    }
    for a in raw_addrs() {
        if is_qnx(&a.name) {
            continue;
        }
        let i = m.entry(a.name.clone()).or_insert(Iface { state: None, mtu: None, ipv4: vec![], ipv6: vec![] });
        match a.ip {
            IpAddr::V4(_) => i.ipv4.push(format!("{}/{}", a.ip, a.prefix)),
            IpAddr::V6(_) => i.ipv6.push(format!("{}/{}", a.ip, a.prefix)),
        }
    }
    for (name, i) in m.iter_mut() {
        i.state = sys(name, "operstate");
        i.mtu = sys(name, "mtu").and_then(|s| s.parse().ok());
    }
    m
}

pub fn report() -> Value {
    Value::Array(
        collect()
            .into_iter()
            .map(|(name, i)| json!({ "name": name, "state": i.state, "mtu": i.mtu, "ipv4": i.ipv4, "ipv6": i.ipv6 }))
            .collect(),
    )
}

pub fn local_conflict(c: Cidr) -> Option<String> {
    for a in raw_addrs() {
        if let IpAddr::V4(ip) = a.ip {
            if ip.is_loopback() {
                continue;
            }
            let net = Cidr::new(ip, a.prefix);
            if net.overlaps(&c) {
                return Some(format!("{net} on {}", a.name));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qnx_names() {
        for n in ["qnx0", "qnx7", "qnx254"] {
            assert!(is_qnx(n), "{n}");
        }
        for n in ["qnx", "qnxa", "qnx1a", "eth0", "wqnx0", "lo", ""] {
            assert!(!is_qnx(n), "{n}");
        }
    }

    #[test]
    fn report_has_loopback_and_no_tunnels() {
        let v = report();
        let arr = v.as_array().unwrap();
        assert!(arr.iter().any(|i| i["name"] == "lo"));
        assert!(arr.iter().all(|i| !is_qnx(i["name"].as_str().unwrap())));
        let lo = arr.iter().find(|i| i["name"] == "lo").unwrap();
        assert!(lo["ipv4"].as_array().unwrap().iter().any(|a| a == "127.0.0.1/8"));
    }
}