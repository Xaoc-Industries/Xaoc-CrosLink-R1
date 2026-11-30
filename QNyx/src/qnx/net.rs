use super::cmd;
use crate::{log_message, Link, TEARDOWN_GRACE};
use anyhow::{anyhow, bail, Context, Result};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::Ordering;
use std::thread;

const P2P_NETMASK: &str = "255.255.255.252"; 
const V4_BLACKHOLES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const V6_BLACKHOLES: [&str; 2] = ["::/1", "8000::/1"];
const V4_TUNNEL_ROUTES: [&str; 4] = ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"];

fn e(msg: String) -> anyhow::Error {
    anyhow!(msg)
}

fn v4(s: &str, what: &str) -> Result<Ipv4Addr> {
    s.parse().map_err(|_| anyhow!("{what} {s:?} is not an IPv4 address"))
}

pub(crate) fn configure_interface(iface: &str, local_ip: &str, peer_ip: &str) -> Result<()> {
    let local = v4(local_ip, "tunnel address")?.to_string();
    let peer = v4(peer_ip, "peer tunnel address")?.to_string();
    cmd::run("ifconfig", &[iface, "inet", &local, &peer, "netmask", P2P_NETMASK, "up"])
        .map_err(e)
        .context("Failed network address assignment / link activation sequence")?;
    
    let _ = cmd::run("ifconfig", &[iface, "inet6", "ifdisabled"]);
    Ok(())
}


pub(crate) fn parse_route_get(text: &str) -> (Option<String>, Option<String>) {
    let (mut gw, mut dev) = (None, None);
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("gateway:") {
            gw = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("interface:") {
            dev = Some(v.trim().to_string());
        }
    }
    (gw, dev)
}

fn local_ipv4_of(dev: &str) -> Option<Ipv4Addr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cur = head;
    while !cur.is_null() && found.is_none() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name == dev && !ifa.ifa_addr.is_null() && unsafe { (*ifa.ifa_addr).sa_family } as i32 == libc::AF_INET {
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            found = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
        }
    }
    unsafe { libc::freeifaddrs(head) };
    found
}

pub(crate) fn pin_host_route(host_ip: &str) -> Result<()> {
    v4(host_ip, "server address").with_context(|| format!("Route lookup for {} failed", host_ip))?;
    let out = cmd::output("route", &["-n", "get", host_ip])
        .map_err(e)
        .with_context(|| format!("Route lookup for {} failed", host_ip))?;
    let (gw, dev) = parse_route_get(&out);
    let dev = dev.ok_or_else(|| anyhow!("Could not determine egress device for {}", host_ip))?;
    let via_gw = gw.as_deref().and_then(|g| g.parse::<Ipv4Addr>().ok());
    let via = match via_gw {
        Some(g) => g,
        
        None => local_ipv4_of(&dev).ok_or_else(|| anyhow!("No IPv4 address on egress device {} for {}", dev, host_ip))?,
    }
    .to_string();
    let _ = cmd::run("route", &["delete", "-host", host_ip]); 
    let mut args = vec!["add", "-host", host_ip, via.as_str()];
    if via_gw.is_none() {
        args.push("-interface");
    }
    cmd::run("route", &args).map_err(e).with_context(|| format!("Static route pin for {} rejected", host_ip))
}

pub(crate) fn ipv4_forwarding_enabled() -> bool {
    cmd::output("sysctl", &["-n", "net.inet.ip.forwarding"]).map_or(false, |s| s.trim() == "1")
}

pub(crate) fn set_ipv4_forwarding(enabled: bool) -> Result<()> {
    let setting = format!("net.inet.ip.forwarding={}", if enabled { "1" } else { "0" });
    cmd::run("sysctl", &[&setting]).map_err(e).with_context(|| format!("{} rejected", setting))
}

fn ipv6_available() -> bool {
    let s = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    if s >= 0 {
        unsafe { libc::close(s) };
        true
    } else {
        
        
        std::io::Error::last_os_error().raw_os_error() != Some(libc::EAFNOSUPPORT)
    }
}

pub(crate) fn arm_kill_switch() -> Result<()> {
    for prefix in V4_BLACKHOLES {
        let _ = cmd::run("route", &["delete", "-net", prefix]);
        cmd::run("route", &["add", "-net", prefix, "127.0.0.1", "-blackhole"])
            .map_err(e)
            .with_context(|| format!("Kill switch route install ({}) rejected", prefix))?;
    }
    if ipv6_available() {
        for prefix in V6_BLACKHOLES {
            let _ = cmd::run("route", &["delete", "-inet6", "-net", prefix]);
            cmd::run("route", &["add", "-inet6", "-net", prefix, "::1", "-blackhole"])
                .map_err(e)
                .with_context(|| format!("Kill switch route install ({}) rejected", prefix))?;
        }
    }
    Ok(())
}

pub(crate) fn disarm_kill_switch() {
    for prefix in V4_BLACKHOLES {
        let _ = cmd::run("route", &["delete", "-net", prefix]);
    }
    if ipv6_available() {
        for prefix in V6_BLACKHOLES {
            let _ = cmd::run("route", &["delete", "-inet6", "-net", prefix]);
        }
    }
}

pub(crate) fn set_default_via_tunnel(iface: &str, peer_tunnel_ip: &str) -> Result<()> {
    let peer = v4(peer_tunnel_ip, "peer tunnel address")?.to_string();
    let _ = iface; 
    for prefix in V4_TUNNEL_ROUTES {
        let _ = cmd::run("route", &["delete", "-net", prefix]);
        cmd::run("route", &["add", "-net", prefix, &peer])
            .map_err(e)
            .with_context(|| format!("Default route install ({}) rejected", prefix))?;
    }
    Ok(())
}


pub(crate) fn destroy_interface(iface: &str) {
    if let Err(msg) = cmd::run("ifconfig", &[iface, "destroy"]) {
        log_message(&format!("[!] Could not destroy interface {}: {}", iface, msg));
    }
}



pub(crate) fn teardown_link(link: Link, tun_fd: RawFd, iface: Option<&str>) {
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
        destroy_interface(ifname);
    }
}



pub(crate) fn translate_ip_cmd(args: &[&str]) -> Result<Vec<String>> {
    match args {
        ["route", verb @ ("add" | "del"), cidr, "via", gw, "dev", _dev] => {
            let (net, bits) = cidr.split_once('/').ok_or_else(|| anyhow!("route destination {cidr:?} is not a CIDR"))?;
            v4(net, "route destination")?;
            if bits.parse::<u8>().map_or(true, |b| b > 32) {
                bail!("route prefix length {bits:?} is invalid");
            }
            let gw = v4(gw, "route gateway")?;
            let verb = if *verb == "add" { "add" } else { "delete" };
            Ok(vec![verb.into(), "-net".into(), (*cidr).into(), gw.to_string()])
        }
        _ => bail!("unsupported route request on QNX: {}", args.join(" ")),
    }
}

pub(crate) fn ip_cmd(args: &[&str]) -> Result<()> {
    let t = translate_ip_cmd(args)?;
    let refs: Vec<&str> = t.iter().map(String::as_str).collect();
    cmd::run("route", &refs).map_err(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_route_get() {
        let txt = "   route to: 203.0.113.9\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n        fib: 0\n  interface: genet0\n      flags: <UP,GATEWAY,DONE,STATIC>\n";
        assert_eq!(parse_route_get(txt), (Some("192.168.1.1".into()), Some("genet0".into())));
        let direct = "   route to: 192.168.1.50\ndestination: 192.168.1.0\n  interface: genet0\n";
        assert_eq!(parse_route_get(direct), (None, Some("genet0".into())));
    }

    #[test]
    fn translates_only_the_forms_tunnels_rs_emits() {
        assert_eq!(
            translate_ip_cmd(&["route", "add", "10.9.0.0/16", "via", "10.1.2.1", "dev", "qnx0"]).unwrap(),
            ["add", "-net", "10.9.0.0/16", "10.1.2.1"]
        );
        assert_eq!(
            translate_ip_cmd(&["route", "del", "10.9.0.0/16", "via", "10.1.2.1", "dev", "qnx0"]).unwrap(),
            ["delete", "-net", "10.9.0.0/16", "10.1.2.1"]
        );
        for bad in [
            &["route", "add", "10.9.0.0", "via", "10.1.2.1", "dev", "qnx0"][..],
            &["route", "add", "10.9.0.0/33", "via", "10.1.2.1", "dev", "qnx0"][..],
            &["route", "add", "10.9.0.0/16", "via", "10.1.2.1; reboot", "dev", "qnx0"][..],
            &["link", "delete", "dev", "qnx0"][..],
            &["route", "flush"][..],
        ] {
            assert!(translate_ip_cmd(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tunnel_routes_are_strictly_more_specific_than_the_kill_switch() {
        
        let plen = |s: &str| s.split_once('/').unwrap().1.parse::<u8>().unwrap();
        assert!(V4_TUNNEL_ROUTES.iter().all(|t| plen(t) > V4_BLACKHOLES.iter().map(|b| plen(b)).max().unwrap()));
        
        let first = |s: &str| s.split_once('/').unwrap().0.split('.').next().unwrap().parse::<u8>().unwrap();
        let mut tops: Vec<u8> = V4_TUNNEL_ROUTES.iter().map(|t| first(t)).collect();
        tops.sort();
        assert_eq!(tops, [0, 64, 128, 192]);
    }
}
