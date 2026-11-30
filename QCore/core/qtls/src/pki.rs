
use crate::sign::MlDsa87Key;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

const OID_MLDSA87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
const OID_NC: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub const MLDSA87_PUB_LEN: usize = 2592;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        v.push(0x80 | (b.len() - skip) as u8);
        v.extend_from_slice(&b[skip..]);
    }
    v.extend_from_slice(content);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(o: &[u8]) -> Vec<u8> {
    tlv(0x06, o)
}

fn uint(bytes: &[u8]) -> Vec<u8> {
    let b: &[u8] = {
        let skip = bytes.iter().take_while(|&&x| x == 0).count().min(bytes.len().saturating_sub(1));
        &bytes[skip..]
    };
    let mut c = Vec::new();
    if b.first().is_some_and(|&x| x & 0x80 != 0) {
        c.push(0);
    }
    c.extend_from_slice(b);
    tlv(0x02, &c)
}

fn bits(b: &[u8]) -> Vec<u8> {
    let mut c = vec![0u8];
    c.extend_from_slice(b);
    tlv(0x03, &c)
}

fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn alg_mldsa87() -> Vec<u8> {
    seq(&[&oid(OID_MLDSA87)])
}

pub fn spki_mldsa87(public_key: &[u8]) -> Vec<u8> {
    seq(&[&alg_mldsa87(), &bits(public_key)])
}

fn name(org: Option<&str>, cn: &str) -> Vec<u8> {
    let rdn = |o: &[u8], v: &str| tlv(0x31, &seq(&[&oid(o), &tlv(0x0c, v.as_bytes())]));
    let mut parts = Vec::new();
    if let Some(o) = org {
        parts.push(rdn(OID_O, o));
    }
    parts.push(rdn(OID_CN, cn));
    tlv(0x30, &parts.concat())
}

fn civil(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d, (sod / 3600) as u32, ((sod % 3600) / 60) as u32, (sod % 60) as u32)
}

fn time(secs: u64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = civil(secs);
    if (1950..2050).contains(&y) {
        tlv(0x17, format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes())
    } else {
        tlv(0x18, format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes())
    }
}

fn ext(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(id), &tlv(0x01, &[0xff]), &octets(value)])
    } else {
        seq(&[&oid(id), &octets(value)])
    }
}

fn key_id(public_key: &[u8]) -> Vec<u8> {
    Sha256::digest(public_key)[..20].to_vec()
}

fn serial() -> Result<Vec<u8>, String> {
    let mut s = [0u8; 16];
    getrandom::fill(&mut s).map_err(|e| format!("OS RNG failed: {e}"))?;
    s[0] = (s[0] & 0x7f) | 0x01;
    Ok(uint(&s))
}

fn sign_tbs(key: &MlDsa87Key, tbs: Vec<u8>) -> Result<Vec<u8>, String> {
    let sig = key.sign(&tbs).map_err(|e| e.to_string())?;
    Ok(seq(&[&tbs, &alg_mldsa87(), &bits(&sig)]))
}

pub fn ca_certificate(key: &MlDsa87Key, common_name: &str, permitted_dns: &[String], not_before: u64, not_after: u64) -> Result<Vec<u8>, String> {
    let pk = key.public_key_raw();
    let mut exts = vec![
        ext(OID_BC, true, &seq(&[&tlv(0x01, &[0xff]), &uint(&[0])])),
        ext(OID_KU, true, &bits_with_unused(&[0x06], 1)),
        ext(OID_SKI, false, &octets(&key_id(&pk))),
    ];
    if !permitted_dns.is_empty() {
        let subtrees: Vec<u8> = permitted_dns.iter().map(|d| seq(&[&tlv(0x82, d.as_bytes())])).collect::<Vec<_>>().concat();
        exts.push(ext(OID_NC, true, &seq(&[&tlv(0xa0, &subtrees)])));
    }
    let subject = name(Some("Xaoc Industries"), common_name);
    let tbs = seq(&[
        &tlv(0xa0, &uint(&[2])),
        &serial()?,
        &alg_mldsa87(),
        &subject,
        &seq(&[&time(not_before), &time(not_after)]),
        &subject,
        &spki_mldsa87(&pk),
        &tlv(0xa3, &tlv(0x30, &exts.concat())),
    ]);
    sign_tbs(key, tbs)
}

fn bits_with_unused(b: &[u8], unused: u8) -> Vec<u8> {
    let mut c = vec![unused];
    c.extend_from_slice(b);
    tlv(0x03, &c)
}

pub fn leaf_certificate(
    ca_key: &MlDsa87Key,
    ca_cert: &[u8],
    leaf_public_key: &[u8],
    dns_names: &[String],
    ips: &[IpAddr],
    not_before: u64,
    not_after: u64,
) -> Result<Vec<u8>, String> {
    if leaf_public_key.len() != MLDSA87_PUB_LEN {
        return Err("the leaf key must be ML-DSA-87".into());
    }
    if dns_names.is_empty() && ips.is_empty() {
        return Err("a server certificate needs at least one DNS name or IP address".into());
    }
    let ca = parse_certificate(ca_cert).ok_or("the CA certificate is not a valid ML-DSA-87 certificate")?;
    if ca.public_key != ca_key.public_key_raw() {
        return Err("the CA key does not match the CA certificate".into());
    }
    let mut san = Vec::new();
    for d in dns_names {
        san.extend(tlv(0x82, d.as_bytes()));
    }
    for ip in ips {
        match ip {
            IpAddr::V4(a) => san.extend(tlv(0x87, &a.octets())),
            IpAddr::V6(a) => san.extend(tlv(0x87, &a.octets())),
        }
    }
    let exts = [
        ext(OID_BC, true, &seq(&[])),
        ext(OID_KU, true, &bits_with_unused(&[0x80], 7)),
        ext(OID_EKU, false, &seq(&[&oid(OID_SERVER_AUTH)])),
        ext(OID_SAN, false, &tlv(0x30, &san)),
        ext(OID_SKI, false, &octets(&key_id(leaf_public_key))),
        ext(OID_AKI, false, &seq(&[&tlv(0x80, &key_id(&ca.public_key))])),
    ];
    let cn = dns_names.first().cloned().unwrap_or_else(|| ips[0].to_string());
    let tbs = seq(&[
        &tlv(0xa0, &uint(&[2])),
        &serial()?,
        &alg_mldsa87(),
        &ca.subject,
        &seq(&[&time(not_before), &time(not_after)]),
        &name(None, &cn),
        &spki_mldsa87(leaf_public_key),
        &tlv(0xa3, &tlv(0x30, &exts.concat())),
    ]);
    sign_tbs(ca_key, tbs)
}

pub fn mldsa87_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    seq(&[&uint(&[0]), &alg_mldsa87(), &octets(&tlv(0x80, seed))])
}

fn read(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize), &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    let whole = &input[..input.len() - rest.len() + len];
    Some((tag, &rest[..len], &rest[len..], whole))
}

pub fn mldsa87_seed_from_pkcs8(der: &[u8]) -> Option<[u8; 32]> {
    let (0x30, body, _, _) = read(der)? else { return None };
    let (0x02, _, rest, _) = read(body)? else { return None };
    let (0x30, alg, rest, _) = read(rest)? else { return None };
    let (0x06, o, _, _) = read(alg)? else { return None };
    if o != OID_MLDSA87 {
        return None;
    }
    let (0x04, key, _, _) = read(rest)? else { return None };
    let seed = match read(key)? {
        (0x80, s, _, _) => s,
        (0x30, both, _, _) => match read(both)? {
            (0x04, s, _, _) => s,
            _ => return None,
        },
        _ => return None,
    };
    seed.try_into().ok()
}

pub struct ParsedCert {
    pub subject: Vec<u8>,
    pub public_key: Vec<u8>,
    pub is_ca: bool,
}

pub fn parse_certificate(der: &[u8]) -> Option<ParsedCert> {
    let (0x30, cert, _, _) = read(der)? else { return None };
    let (0x30, tbs, _, _) = read(cert)? else { return None };
    let (0xa0, _, rest, _) = read(tbs)? else { return None };
    let (0x02, _, rest, _) = read(rest)? else { return None };
    let (0x30, _, rest, _) = read(rest)? else { return None };
    let (0x30, _, rest, _) = read(rest)? else { return None };
    let (0x30, _, rest, _) = read(rest)? else { return None };
    let (0x30, _, rest, subject) = read(rest)? else { return None };
    let (0x30, spki, rest, _) = read(rest)? else { return None };
    let (0x30, alg, spki_rest, _) = read(spki)? else { return None };
    let (0x06, o, _, _) = read(alg)? else { return None };
    if o != OID_MLDSA87 {
        return None;
    }
    let (0x03, bs, _, _) = read(spki_rest)? else { return None };
    let public_key = bs.get(1..)?.to_vec();
    if public_key.len() != MLDSA87_PUB_LEN {
        return None;
    }
    let is_ca = find_ext(rest, OID_BC).and_then(|v| read(v)).is_some_and(|(_, bc, _, _)| matches!(read(bc), Some((0x01, [0xff], _, _))));
    Some(ParsedCert { subject: subject.to_vec(), public_key, is_ca })
}

fn find_ext<'a>(after_spki: &'a [u8], want: &[u8]) -> Option<&'a [u8]> {
    let mut rest = after_spki;
    while let Some((tag, body, next, _)) = read(rest) {
        if tag == 0xa3 {
            let (0x30, mut exts, _, _) = read(body)? else { return None };
            while let Some((0x30, e, n, _)) = read(exts) {
                let (0x06, id, mut r, _) = read(e)? else { return None };
                if let Some((0x01, _, r2, _)) = read(r) {
                    r = r2;
                }
                if id == want {
                    let (0x04, v, _, _) = read(r)? else { return None };
                    return Some(v);
                }
                exts = n;
            }
            return None;
        }
        rest = next;
    }
    None
}

pub fn signed_by(cert: &[u8], issuer_public_key: &[u8]) -> bool {
    let Some((0x30, body, _, _)) = read(cert) else { return false };
    let Some((0x30, _, rest, tbs)) = read(body) else { return false };
    let Some((0x30, _, rest, _)) = read(rest) else { return false };
    let Some((0x03, sig, _, _)) = read(rest) else { return false };
    sig.len() > 1 && crate::sign::mldsa87_verify(issuer_public_key, tbs, &sig[1..])
}

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn pem(label: &str, der: &[u8]) -> String {
    let mut s = String::new();
    for c in der.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    let body: Vec<&str> = s.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", body.join("\n"))
}
