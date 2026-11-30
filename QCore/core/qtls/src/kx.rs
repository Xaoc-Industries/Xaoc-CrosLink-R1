
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

fn bad_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;

#[derive(Debug)]
pub struct MlKem1024Group;

pub static MLKEM1024: &dyn SupportedKxGroup = &MlKem1024Group;

impl SupportedKxGroup for MlKem1024Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (dk, ek) = <ml_kem::MlKem1024 as Kem>::generate_keypair();
        let ek = ml_kem::KeyExport::to_bytes(&ek).to_vec();
        Ok(Box::new(ActiveMlKem1024 { dk, ek }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM1024_EK_LEN {
            return Err(bad_share());
        }
        let ek = <ml_kem::ml_kem_1024::EncapsulationKey as ml_kem::TryKeyInit>::new_from_slice(client_share).map_err(|_| bad_share())?;
        let (ct, mut ss) = ek.encapsulate();
        let out = CompletedKeyExchange { group: self.name(), pub_key: ct.to_vec(), secret: SharedSecret::from(ss.as_slice()) };
        ss.as_mut_slice().zeroize();
        Ok(out)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem1024 {
    dk: ml_kem::ml_kem_1024::DecapsulationKey,
    ek: Vec<u8>,
}

impl ActiveKeyExchange for ActiveMlKem1024 {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != MLKEM1024_CT_LEN {
            return Err(bad_share());
        }
        let mut ss = self.dk.decapsulate_slice(peer).map_err(|_| bad_share())?;
        let out = SharedSecret::from(ss.as_slice());
        ss.as_mut_slice().zeroize();
        Ok(out)
    }
    fn pub_key(&self) -> &[u8] {
        &self.ek
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }
}

#[cfg(feature = "server")]
pub use classical::{SECP256R1, X25519, X25519MLKEM768};

#[cfg(feature = "server")]
mod classical {
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn random32() -> Result<[u8; 32], Error> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(b)
    }

    fn x25519_keypair() -> Result<(StaticSecret, [u8; 32]), Error> {
        let mut r = random32()?;
        let sk = StaticSecret::from(r);
        r.zeroize();
        let pk = PublicKey::from(&sk).to_bytes();
        Ok((sk, pk))
    }

    fn x25519_shared(sk: &StaticSecret, peer: &[u8]) -> Result<[u8; 32], Error> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| bad_share())?;
        let ss = sk.diffie_hellman(&PublicKey::from(peer));
        if !ss.was_contributory() {
            return Err(bad_share());
        }
        Ok(ss.to_bytes())
    }

    #[derive(Debug)]
    pub struct X25519Group;
    pub static X25519: &dyn SupportedKxGroup = &X25519Group;

    impl SupportedKxGroup for X25519Group {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            let (sk, pk) = x25519_keypair()?;
            Ok(Box::new(ActiveX25519 { sk, pk }))
        }
        fn name(&self) -> NamedGroup {
            NamedGroup::X25519
        }
        fn usable_for_version(&self, version: ProtocolVersion) -> bool {
            version == ProtocolVersion::TLSv1_3
        }
    }

    struct ActiveX25519 {
        sk: StaticSecret,
        pk: [u8; 32],
    }

    impl ActiveKeyExchange for ActiveX25519 {
        fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
            let mut ss = x25519_shared(&self.sk, peer)?;
            let out = SharedSecret::from(&ss[..]);
            ss.zeroize();
            Ok(out)
        }
        fn pub_key(&self) -> &[u8] {
            &self.pk
        }
        fn group(&self) -> NamedGroup {
            NamedGroup::X25519
        }
    }

    #[derive(Debug)]
    pub struct Secp256r1Group;
    pub static SECP256R1: &dyn SupportedKxGroup = &Secp256r1Group;

    impl SupportedKxGroup for Secp256r1Group {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let sk = loop {
                let mut r = random32()?;
                let k = p256::SecretKey::from_slice(&r);
                r.zeroize();
                if let Ok(k) = k {
                    break k;
                }
            };
            let pk = sk.public_key().to_encoded_point(false).as_bytes().to_vec();
            Ok(Box::new(ActiveP256 { sk, pk }))
        }
        fn name(&self) -> NamedGroup {
            NamedGroup::secp256r1
        }
        fn usable_for_version(&self, version: ProtocolVersion) -> bool {
            version == ProtocolVersion::TLSv1_3
        }
    }

    struct ActiveP256 {
        sk: p256::SecretKey,
        pk: Vec<u8>,
    }

    impl ActiveKeyExchange for ActiveP256 {
        fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
            if peer.len() != 65 || peer[0] != 4 {
                return Err(bad_share());
            }
            let peer = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| bad_share())?;
            let ss = p256::ecdh::diffie_hellman(self.sk.to_nonzero_scalar(), peer.as_affine());
            Ok(SharedSecret::from(ss.raw_secret_bytes().as_slice()))
        }
        fn pub_key(&self) -> &[u8] {
            &self.pk
        }
        fn group(&self) -> NamedGroup {
            NamedGroup::secp256r1
        }
    }

    const MLKEM768_EK_LEN: usize = 1184;
    const MLKEM768_CT_LEN: usize = 1088;

    #[derive(Debug)]
    pub struct X25519MlKem768Group;
    pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

    impl SupportedKxGroup for X25519MlKem768Group {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            let (dk, ek) = <ml_kem::MlKem768 as Kem>::generate_keypair();
            let (sk, pk) = x25519_keypair()?;
            let mut share = ml_kem::KeyExport::to_bytes(&ek).to_vec();
            share.extend_from_slice(&pk);
            Ok(Box::new(ActiveHybrid { dk, sk, share }))
        }

        fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
            if client_share.len() != MLKEM768_EK_LEN + 32 {
                return Err(bad_share());
            }
            let (pq, cl) = client_share.split_at(MLKEM768_EK_LEN);
            let ek = <ml_kem::ml_kem_768::EncapsulationKey as ml_kem::TryKeyInit>::new_from_slice(pq).map_err(|_| bad_share())?;
            let (ct, mut pq_ss) = ek.encapsulate();
            let (sk, pk) = x25519_keypair()?;
            let mut cl_ss = x25519_shared(&sk, cl)?;
            let mut pub_key = ct.to_vec();
            pub_key.extend_from_slice(&pk);
            let mut secret = pq_ss.to_vec();
            secret.extend_from_slice(&cl_ss);
            let out = CompletedKeyExchange { group: self.name(), pub_key, secret: SharedSecret::from(&secret[..]) };
            pq_ss.as_mut_slice().zeroize();
            cl_ss.zeroize();
            secret.zeroize();
            Ok(out)
        }

        fn name(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
        fn usable_for_version(&self, version: ProtocolVersion) -> bool {
            version == ProtocolVersion::TLSv1_3
        }
    }

    struct ActiveHybrid {
        dk: ml_kem::ml_kem_768::DecapsulationKey,
        sk: StaticSecret,
        share: Vec<u8>,
    }

    impl ActiveKeyExchange for ActiveHybrid {
        fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
            if peer.len() != MLKEM768_CT_LEN + 32 {
                return Err(bad_share());
            }
            let (ct, cl) = peer.split_at(MLKEM768_CT_LEN);
            let mut pq_ss = self.dk.decapsulate_slice(ct).map_err(|_| bad_share())?;
            let mut cl_ss = x25519_shared(&self.sk, cl)?;
            let mut secret = pq_ss.to_vec();
            secret.extend_from_slice(&cl_ss);
            let out = SharedSecret::from(&secret[..]);
            pq_ss.as_mut_slice().zeroize();
            cl_ss.zeroize();
            secret.zeroize();
            Ok(out)
        }
        fn pub_key(&self) -> &[u8] {
            &self.share
        }
        fn group(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
    }
}
