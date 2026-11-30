use super::{BufPool, PacketBuf, HDR_SIZE, NONCE_LEN, TX_PAYLOAD_OFF};
use crate::tun::vnet::{Device, HEADER_LEN};
use libc::{c_void, iovec};
use std::collections::HashMap;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(super) const FRAME_TYPE: u8 = 2;
pub(super) const META_LEN: usize = 22;
const DATA_OFF: usize = TX_PAYLOAD_OFF + META_LEN;
const MAX_PACKET: usize = 65535;
const MAX_FRAGMENTS: usize = 128;
pub(super) const MAX_CHUNK: usize = 1410;
const ASSEMBLIES: usize = 64;
const MAX_HELD_FRAGMENTS: usize = 4096;
const EXPIRE: Duration = Duration::from_millis(250);
const SWEEP: Duration = Duration::from_millis(10);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn empty_iov() -> iovec { iovec { iov_base: std::ptr::null_mut(), iov_len: 0 } }
fn le16(b: &[u8], off: usize) -> usize { u16::from_le_bytes([b[off], b[off + 1]]) as usize }
fn be16(b: &[u8], off: usize) -> usize { u16::from_be_bytes([b[off], b[off + 1]]) as usize }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Meta {
    id: u64,
    total: usize,
    index: usize,
    count: usize,
    vnet: [u8; HEADER_LEN],
}
impl Meta {
    fn decode(payload: &[u8]) -> io::Result<Self> {
        if payload.len() <= META_LEN { return Err(invalid("short offload fragment")); }
        let m = Self {
            id: u64::from_le_bytes(payload[..8].try_into().unwrap()),
            total: le16(payload, 8), index: payload[10] as usize, count: payload[11] as usize,
            vnet: payload[12..22].try_into().unwrap(),
        };
        let len = payload.len() - META_LEN;
        if m.total < 20 || m.count == 0 || m.count > MAX_FRAGMENTS
            || m.index >= m.count || len > MAX_CHUNK || len > m.total
            || m.count > m.total || m.total > m.count * MAX_CHUNK
            || (m.count == 1 && len != m.total)
        { return Err(invalid("invalid offload fragment geometry")); }
        validate_vnet(&m.vnet, m.total)?;
        Ok(m)
    }
    fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.id.to_le_bytes());
        out[8..10].copy_from_slice(&(self.total as u16).to_le_bytes());
        out[10] = self.index as u8; out[11] = self.count as u8;
        out[12..22].copy_from_slice(&self.vnet);
    }
    fn same_packet(&self, other: &Self) -> bool {
        self.id == other.id && self.total == other.total && self.count == other.count
            && self.vnet == other.vnet
    }
}

pub(super) fn rekey_payload(frame: &[u8]) -> Option<&[u8]> {
    let m = Meta::decode(frame).ok()?;
    if m.count != 1 { return None; }
    let packet = &frame[META_LEN..];
    let ihl = validate_ip(packet, m.total, &m.vnet).ok()?;
    if packet[9] != 17 || be16(packet, 6) & 0x3fff != 0 || packet.len() < ihl + 8 {
        return None;
    }
    let udp = &packet[ihl..];
    if be16(udp, 2) != 1234 || be16(udp, 4) != udp.len()
        || udp.len() != 8 + b"QNYX_REKEY_SIG".len() + 64
        || !udp[8..].starts_with(b"QNYX_REKEY_SIG")
    { return None; }
    Some(packet)
}

fn validate_vnet(h: &[u8; HEADER_LEN], total: usize) -> io::Result<()> {
    if h[0] & !3 != 0 || h[0] == 3 { return Err(invalid("unsupported checksum flags")); }
    let kind = h[1] & 0x7f;
    if kind != 0 && kind != 1 { return Err(invalid("only IPv4 TCP GSO is supported")); }
    if kind == 0 && h[1] != 0 { return Err(invalid("ECN without TCP GSO")); }
    if h[0] & 1 != 0 && le16(h, 6) + le16(h, 8) + 2 > total {
        return Err(invalid("partial checksum outside packet"));
    }
    if kind != 0 {
        let hdr_len = le16(h, 2) as usize;
        let gso_size = le16(h, 4) as usize;
        if hdr_len < 40 || hdr_len > total || gso_size < 500 || gso_size > total.saturating_sub(hdr_len) {
            return Err(invalid("invalid TCP GSO metadata"));
        }
        let payload_len = total - hdr_len;
        let segments = payload_len.saturating_add(gso_size - 1) / gso_size;
        if segments > 64 { return Err(invalid("TCP GSO segment count exceeds limit")); }
    }
    Ok(())
}

pub(super) struct Reader {
    fd: RawFd,
    device: Device,
    pool: BufPool,
    posted: Vec<Box<PacketBuf>>,
    iov: Vec<iovec>,
    chunk: usize,
    pending: usize,
    next: usize,
    meta: Meta,
    next_id: u64,
}
impl Reader {
    pub(super) fn new(fd: RawFd, pool: BufPool, bucket_size: u16) -> io::Result<Self> {
        let device = Device::inspect(fd)?;
        Self::with_device(fd, pool, bucket_size, device)
    }
    fn with_device(fd: RawFd, pool: BufPool, bucket_size: u16, device: Device) -> io::Result<Self> {
        let mut chunk = device.mtu.min(MAX_CHUNK);
        if bucket_size != 0 { chunk = chunk.min((bucket_size as usize).saturating_sub(HDR_SIZE)); }
        if chunk < 512 { return Err(invalid("offload transport needs an inner MTU >= 512")); }
        let capacity = if device.vnet { MAX_PACKET + 1 } else { device.mtu + 1 };
        let slots = (capacity + chunk - 1) / chunk;
        if slots > MAX_FRAGMENTS { return Err(invalid("too many fragments")); }
        let mut posted: Vec<_> = (0..slots).map(|_| pool.acquire()).collect();
        let mut iov = vec![empty_iov(); slots + 1];
        for (i, b) in posted.iter_mut().enumerate() {
            iov[i + 1] = iovec { iov_base: unsafe { b.data.as_mut_ptr().add(DATA_OFF) } as *mut c_void, iov_len: chunk };
        }
        Ok(Self { fd, device, pool, posted, iov, chunk, pending: 0, next: 0,
            meta: Meta { id: 0, total: 0, index: 0, count: 0, vnet: [0; HEADER_LEN] }, next_id: 0 })
    }
    pub(super) fn read_frame(&mut self) -> io::Result<Box<PacketBuf>> {
        if self.next == self.pending {
            let mut vnet = [0u8; HEADER_LEN];
            self.iov[0] = iovec { iov_base: vnet.as_mut_ptr() as *mut c_void,
                iov_len: if self.device.vnet { HEADER_LEN } else { 0 } };
            let n = unsafe { libc::readv(self.fd, self.iov.as_ptr(), self.iov.len() as libc::c_int) };
            if n < 0 { return Err(io::Error::last_os_error()); }
            if n == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed")); }
            let total = (n as usize).checked_sub(self.iov[0].iov_len).ok_or_else(|| invalid("short TUN header"))?;
            if !(20..=MAX_PACKET).contains(&total) { return Err(invalid("oversized or short TUN packet")); }
            if !self.device.vnet && total > self.device.mtu { return Err(invalid("plain TUN packet exceeds MTU")); }
            validate_vnet(&vnet, total)?;
            let first = &self.posted[0].data[DATA_OFF..DATA_OFF + total.min(self.chunk)];
            validate_ip(first, total, &vnet)?;
            let count = (total + self.chunk - 1) / self.chunk;
            self.meta = Meta { id: self.next_id, total, index: 0, count, vnet };
            self.next_id = self.next_id.checked_add(1).ok_or_else(|| invalid("packet id exhausted"))?;
            self.pending = count; self.next = 0;
        }
        let i = self.next;
        let mut b = std::mem::replace(&mut self.posted[i], self.pool.acquire());
        self.iov[i + 1].iov_base = unsafe { self.posted[i].data.as_mut_ptr().add(DATA_OFF) } as *mut c_void;
        let len = (self.meta.total - i * self.chunk).min(self.chunk);
        self.meta.index = i;
        self.meta.encode(&mut b.data[TX_PAYLOAD_OFF..DATA_OFF]);
        b.data[NONCE_LEN] = FRAME_TYPE;
        b.payload_len = META_LEN + len;
        self.next += 1;
        Ok(b)
    }
}
impl Drop for Reader {
    fn drop(&mut self) { for b in self.posted.drain(..) { self.pool.release(b); } }
}

struct Assembly {
    meta: Meta,
    born: Instant,
    parts: [Option<Box<PacketBuf>>; MAX_FRAGMENTS],
    received: usize,
    bytes: usize,
}
impl Assembly {
    fn empty() -> Self {
        Self { meta: Meta { id: 0, total: 0, index: 0, count: 0, vnet: [0; HEADER_LEN] },
            born: Instant::now(), parts: std::array::from_fn(|_| None), received: 0, bytes: 0 }
    }
}

pub(super) struct Writer {
    fd: RawFd,
    device: Device,
    pool: BufPool,
    slots: Vec<Assembly>,
    map: HashMap<u64, usize>,
    free: Vec<usize>,
    held: usize,
    last_sweep: Instant,
}
impl Writer {
    pub(super) fn with_device(fd: RawFd, pool: BufPool, device: Device) -> Self {
        Self { fd, device, pool, slots: (0..ASSEMBLIES).map(|_| Assembly::empty()).collect(),
            map: HashMap::with_capacity(ASSEMBLIES), free: (0..ASSEMBLIES).rev().collect(),
            held: 0, last_sweep: Instant::now() }
    }
    fn release_slot(&mut self, slot: usize) {
        let a = &mut self.slots[slot];
        self.map.remove(&a.meta.id);
        self.held -= a.received;
        for p in a.parts[..a.meta.count].iter_mut() {
            if let Some(b) = p.take() { self.pool.release(b); }
        }
        a.received = 0; a.bytes = 0;
        self.free.push(slot);
    }
    pub(super) fn expire(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_sweep) < SWEEP { return; }
        self.last_sweep = now;
        for i in 0..self.slots.len() {
            if self.slots[i].received != 0 && now.duration_since(self.slots[i].born) >= EXPIRE {
                self.release_slot(i);
            }
        }
    }
    fn evict_oldest(&mut self) {
        if let Some(i) = self.map.values().copied().min_by_key(|&i| self.slots[i].born) {
            self.release_slot(i);
        }
    }

    pub(super) fn push(&mut self, b: Box<PacketBuf>, real_len: usize, stop: &AtomicBool) -> io::Result<()> {
        self.expire();
        let m = match Meta::decode(&b.data[TX_PAYLOAD_OFF..TX_PAYLOAD_OFF + real_len]) {
            Ok(m) => m, Err(e) => { self.pool.release(b); return Err(e); }
        };
        if m.count == 1 {
            let slices = [&b.data[DATA_OFF..TX_PAYLOAD_OFF + real_len]];
            let result = inject(self.fd, self.device, &slices, m.total, &m.vnet, stop);
            self.pool.release(b);
            return result;
        }
        if self.held >= MAX_HELD_FRAGMENTS { self.evict_oldest(); }
        let slot = if let Some(&i) = self.map.get(&m.id) { i } else {
            if self.free.is_empty() { self.evict_oldest(); }
            let i = self.free.pop().unwrap();
            self.slots[i].meta = m; self.slots[i].born = Instant::now();
            self.map.insert(m.id, i);
            i
        };
        let a = &mut self.slots[slot];
        if !a.meta.same_packet(&m) || a.parts[m.index].is_some()
            || a.bytes + real_len - META_LEN > m.total
        {
            self.pool.release(b);
            self.release_slot(slot);
            return Err(invalid("inconsistent or duplicate offload fragment"));
        }

        let mut b = b;
        b.payload_len = real_len - META_LEN;
        a.bytes += b.payload_len; a.received += 1;
        a.parts[m.index] = Some(b); self.held += 1;
        if a.received != m.count { return Ok(()); }
        let result = if a.bytes != m.total { Err(invalid("reassembled length mismatch")) } else {
            let mut slices: [&[u8]; MAX_FRAGMENTS] = [&[]; MAX_FRAGMENTS];
            for (i, p) in a.parts[..m.count].iter().enumerate() {
                let p = p.as_ref().unwrap();
                slices[i] = &p.data[DATA_OFF..DATA_OFF + p.payload_len];
            }
            inject(self.fd, self.device, &slices[..m.count], m.total, &m.vnet, stop)
        };
        self.release_slot(slot);
        result
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        for i in 0..self.slots.len() { if self.slots[i].received != 0 { self.release_slot(i); } }
    }
}

fn validate_ip(first: &[u8], total: usize, h: &[u8; HEADER_LEN]) -> io::Result<usize> {
    if first.len() < 20 || first[0] >> 4 != 4 || be16(first, 2) != total {
        return Err(invalid("only complete IPv4 packets up to 65535 bytes are supported"));
    }
    let ihl = (first[0] as usize & 15) * 4;
    if ihl < 20 || ihl > first.len() || ihl > total { return Err(invalid("invalid IPv4 IHL")); }
    if h[1] & 0x7f == 1 {
        if first[9] != 6 || be16(first, 6) & 0x3fff != 0 || first.len() < ihl + 20 {
            return Err(invalid("TCP GSO on a non-TCP or fragmented IPv4 packet"));
        }
        let tcp = ((first[ihl + 12] >> 4) as usize) * 4;
        if tcp < 20 || ihl + tcp > first.len() || ihl + tcp >= total
            || le16(h, 2) < ihl + tcp
            || (h[0] & 1 != 0 && (le16(h, 6) != ihl || le16(h, 8) != 16))
            || first[ihl + 13] & (0x02 | 0x04 | 0x20) != 0
        { return Err(invalid("invalid TCP GSO header")); }
    }
    Ok(ihl)
}

fn write_iov(fd: RawFd, iov: &[iovec], stop: &AtomicBool) -> io::Result<()> {
    let expected: usize = iov.iter().map(|v| v.iov_len).sum();
    loop {
        if stop.load(Ordering::Relaxed) { return Err(io::Error::new(io::ErrorKind::Interrupted, "tunnel stopping")); }
        let n = unsafe { libc::writev(fd, iov.as_ptr(), iov.len() as libc::c_int) };
        if n == expected as isize { return Ok(()); }
        if n >= 0 { return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet writev")); }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted { continue; }
        if e.kind() != io::ErrorKind::WouldBlock { return Err(e); }
        let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        let n = unsafe { libc::poll(&mut p, 1, 100) };
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        if p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN unavailable"));
        }
    }
}

fn borrowed_iov(bytes: &[u8]) -> iovec {
    iovec { iov_base: bytes.as_ptr() as *mut c_void, iov_len: bytes.len() }
}

fn inject(fd: RawFd, device: Device, parts: &[&[u8]], total: usize, h: &[u8; HEADER_LEN], stop: &AtomicBool) -> io::Result<()> {
    let ihl = validate_ip(parts[0], total, h)?;
    if device.vnet {
        let mut iov = [empty_iov(); MAX_FRAGMENTS + 1];
        iov[0] = borrowed_iov(h);
        for (i, p) in parts.iter().enumerate() { iov[i + 1] = borrowed_iov(p); }
        return write_iov(fd, &iov[..parts.len() + 1], stop);
    }

    if h[1] & 0x7f == 1 { return segment_tcp(fd, device.mtu, parts, total, h, ihl, stop); }
    if total > device.mtu { return Err(invalid("plain packet exceeds destination TUN MTU")); }
    if h[0] & 1 != 0 {
        let start = le16(h, 6); let field = start + le16(h, 8);
        let header_len = field + 2;
        if header_len > 120 || header_len > parts[0].len() { return Err(invalid("checksum field outside supported header")); }
        let mut header = [0u8; 120];
        header[..header_len].copy_from_slice(&parts[0][..header_len]);
        let mut sum = Checksum::new();
        visit_range(parts, start, total - start, |p| sum.add(p));
        let mut checksum = sum.finish();
        if parts[0][9] == 17 && field == ihl + 6 && checksum == 0 { checksum = 0xffff; }
        header[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
        return write_range(fd, &header[..header_len], parts, header_len, total - header_len, stop);
    }
    write_range(fd, &[], parts, 0, total, stop)
}

fn visit_range(mut parts: &[&[u8]], mut offset: usize, mut len: usize, mut f: impl FnMut(&[u8])) {
    while !parts.is_empty() && offset >= parts[0].len() { offset -= parts[0].len(); parts = &parts[1..]; }
    for p in parts {
        let n = len.min(p.len() - offset);
        if n != 0 { f(&p[offset..offset + n]); }
        len -= n; offset = 0;
        if len == 0 { break; }
    }
    debug_assert_eq!(len, 0);
}
fn write_range(fd: RawFd, header: &[u8], parts: &[&[u8]], offset: usize, len: usize, stop: &AtomicBool) -> io::Result<()> {
    let mut iov = [empty_iov(); MAX_FRAGMENTS + 1];
    let mut n = 0;
    if !header.is_empty() { iov[n] = borrowed_iov(header); n += 1; }
    visit_range(parts, offset, len, |p| { iov[n] = borrowed_iov(p); n += 1; });
    write_iov(fd, &iov[..n], stop)
}

struct Checksum { sum: u64, high: Option<u8> }
impl Checksum {
    fn new() -> Self { Self { sum: 0, high: None } }
    fn add(&mut self, mut bytes: &[u8]) {
        if let Some(high) = self.high.take() {
            if bytes.is_empty() { self.high = Some(high); return; }
            self.sum += u16::from_be_bytes([high, bytes[0]]) as u64;
            bytes = &bytes[1..];
        }
        let mut chunks = bytes.chunks_exact(2);
        for p in &mut chunks { self.sum += u16::from_be_bytes([p[0], p[1]]) as u64; }
        self.high = chunks.remainder().first().copied();
    }
    fn finish(mut self) -> u16 {
        if let Some(high) = self.high { self.sum += (high as u64) << 8; }
        while self.sum >> 16 != 0 { self.sum = (self.sum & 0xffff) + (self.sum >> 16); }
        !(self.sum as u16)
    }
}
fn segment_tcp(fd: RawFd, mtu: usize, parts: &[&[u8]], total: usize, h: &[u8; HEADER_LEN], ihl: usize, stop: &AtomicBool) -> io::Result<()> {
    let hdr_len = ihl + ((parts[0][ihl + 12] >> 4) as usize) * 4;
    let mss = le16(h, 4).min(mtu.saturating_sub(hdr_len));
    if mss == 0 { return Err(invalid("TCP headers exceed destination MTU")); }
    let first = parts[0];
    let seq = u32::from_be_bytes(first[ihl + 4..ihl + 8].try_into().unwrap());
    let id = be16(first, 4) as u16;
    let mut sent = 0; let mut segment = 0u16;
    while sent < total - hdr_len {
        let take = mss.min(total - hdr_len - sent);
        let mut header = [0u8; 120];
        header[..hdr_len].copy_from_slice(&first[..hdr_len]);
        header[2..4].copy_from_slice(&((hdr_len + take) as u16).to_be_bytes());
        header[4..6].copy_from_slice(&id.wrapping_add(segment).to_be_bytes());
        header[10..12].fill(0);
        let mut ip_sum = Checksum::new(); ip_sum.add(&header[..ihl]);
        header[10..12].copy_from_slice(&ip_sum.finish().to_be_bytes());
        header[ihl + 4..ihl + 8].copy_from_slice(&seq.wrapping_add(sent as u32).to_be_bytes());
        if sent + take != total - hdr_len { header[ihl + 13] &= !(0x01 | 0x08); }
        if sent != 0 { header[ihl + 13] &= !0x80; }
        header[ihl + 16..ihl + 18].fill(0);
        let mut tcp_sum = Checksum::new();
        tcp_sum.add(&header[12..20]); tcp_sum.add(&[0, 6]);
        tcp_sum.add(&((hdr_len - ihl + take) as u16).to_be_bytes());
        tcp_sum.add(&header[ihl..hdr_len]);
        visit_range(parts, hdr_len + sent, take, |p| tcp_sum.add(p));
        header[ihl + 16..ihl + 18].copy_from_slice(&tcp_sum.finish().to_be_bytes());
        write_range(fd, &header[..hdr_len], parts, hdr_len + sent, take, stop)?;
        sent += take; segment = segment.wrapping_add(1);
    }
    Ok(())
}
