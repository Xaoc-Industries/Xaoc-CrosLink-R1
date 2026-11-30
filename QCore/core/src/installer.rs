
use anyhow::{bail, Result};
use serde_json::json;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"QNYXENR1";
pub const FORMAT: &str = "qnyx-enroll-v1";
const MAX_PAYLOAD: usize = 64 * 1024;

pub struct Secrets {
    pub access_code: String,
    pub enroll_secret: Zeroizing<String>,
}

pub fn new_secrets() -> Secrets {
    let mut code = [0u8; 16];
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::fill(&mut code);
    rand::fill(&mut secret[..]);
    Secrets { access_code: hex::encode(code), enroll_secret: Zeroizing::new(hex::encode(&secret[..])) }
}

pub fn template_arch(bin: &[u8]) -> Result<&'static str> {
    if bin.len() < 64 || &bin[..4] != b"\x7fELF" {
        bail!("the QNyx template is not an ELF binary");
    }
    if bin[4] != 2 || bin[5] != 1 {
        bail!("the QNyx template must be a 64-bit little-endian ELF");
    }
    if bin.len() >= 12 && &bin[bin.len() - 8..] == MAGIC {
        bail!("the QNyx template already carries an installer payload; use a plain release binary");
    }
    match u16::from_le_bytes([bin[18], bin[19]]) {
        0x3e => Ok("x86_64"),
        0xb7 => Ok("aarch64"),
        m => bail!("unsupported ELF machine type {m:#x}"),
    }
}

pub struct Spec<'a> {
    pub device: &'a str,
    pub api_base: &'a str,
    pub api_key: &'a str,
    pub access_code: &'a str,
    pub controller_pubkey_b64: &'a str,
    pub enroll_secret_hex: &'a str,
    pub qctrl_ca_pem: &'a str,
    pub created_unix: u64,
}

pub fn build(template: &[u8], s: &Spec) -> Result<Zeroizing<Vec<u8>>> {
    template_arch(template)?;
    let payload = Zeroizing::new(serde_json::to_vec(&json!({
        "format": FORMAT,
        "device": s.device,
        "api_base": s.api_base,
        "api_key": s.api_key,
        "access_code": s.access_code,
        "controller_pubkey": s.controller_pubkey_b64,
        "enroll_secret": s.enroll_secret_hex,
        "qctrl_ca_pem": s.qctrl_ca_pem,
        "created_unix": s.created_unix,
    }))?);
    if payload.len() > MAX_PAYLOAD {
        bail!("installer payload too large");
    }
    let mut out = Zeroizing::new(Vec::with_capacity(template.len() + payload.len() + 12));
    out.extend_from_slice(template);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(MAGIC);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 128];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b
    }

    #[test]
    fn arch_detection_and_refusals() {
        assert_eq!(template_arch(&elf(0x3e)).unwrap(), "x86_64");
        assert_eq!(template_arch(&elf(0xb7)).unwrap(), "aarch64");
        assert!(template_arch(&elf(0x28)).is_err());
        assert!(template_arch(b"#!/bin/sh\n").is_err());
    }

    #[test]
    fn trailer_layout_and_no_double_wrapping() {
        let t = elf(0x3e);
        let s = new_secrets();
        let spec = Spec { device: "d", api_base: "https://x.example", api_key: "k", access_code: &s.access_code, controller_pubkey_b64: "AAAA", enroll_secret_hex: &s.enroll_secret, qctrl_ca_pem: "CA", created_unix: 1 };
        let out = build(&t, &spec).unwrap();
        assert!(out.starts_with(&t));
        assert!(out.ends_with(MAGIC));
        let n = out.len();
        let len = u32::from_le_bytes(out[n - 12..n - 8].try_into().unwrap()) as usize;
        let v: serde_json::Value = serde_json::from_slice(&out[n - 12 - len..n - 12]).unwrap();
        assert_eq!(v["format"], FORMAT);
        assert_eq!(v["access_code"].as_str().unwrap().len(), 32);
        assert_eq!(v["enroll_secret"].as_str().unwrap().len(), 64);
        assert!(build(&out, &spec).is_err(), "an installer cannot be used as a template");
        assert_ne!(new_secrets().access_code, s.access_code);
    }
}
