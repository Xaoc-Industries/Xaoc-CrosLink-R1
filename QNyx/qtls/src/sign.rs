
use crate::pki;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use rustls::crypto::KeyProvider;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use std::sync::Arc;

#[derive(Debug)]
pub struct MlDsa87Verify;

pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &MlDsa87Verify;

pub fn mldsa87_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (EncodedVerifyingKey::<MlDsa87>::try_from(public_key), EncodedSignature::<MlDsa87>::try_from(signature)) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa87>::decode(&sig) else { return false };
    VerifyingKey::<MlDsa87>::decode(&pk).verify_with_context(message, b"", &sig)
}

impl SignatureVerificationAlgorithm for MlDsa87Verify {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        if mldsa87_verify(public_key, message, signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_87
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_87
    }
}

pub struct MlDsa87Key {
    sk: Arc<ml_dsa::SigningKey<MlDsa87>>,
    spki: Vec<u8>,
}

impl MlDsa87Key {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let arr: ml_dsa::B32 = (*seed).into();
        let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&arr);
        let pk = <ml_dsa::SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode();
        let spki = pki::spki_mldsa87(&pk);
        MlDsa87Key { sk: Arc::new(sk), spki }
    }

    pub fn public_key_raw(&self) -> Vec<u8> {
        <ml_dsa::SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&self.sk).encode().to_vec()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self.sk.expanded_key().sign_deterministic(message, b"").map_err(|_| Error::General("ML-DSA-87 signing failed".into()))?;
        Ok(sig.encode().to_vec())
    }
}

impl std::fmt::Debug for MlDsa87Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlDsa87Key")
    }
}

impl SigningKey for MlDsa87Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ML_DSA_87).then(|| Box::new(MlDsa87Signer(self.sk.clone())) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsa87Signer(Arc<ml_dsa::SigningKey<MlDsa87>>);

impl std::fmt::Debug for MlDsa87Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlDsa87Signer")
    }
}

impl Signer for MlDsa87Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self.0.expanded_key().sign_deterministic(message, b"").map_err(|_| Error::General("ML-DSA-87 signing failed".into()))?;
        Ok(sig.encode().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_87
    }
}

#[cfg(feature = "server")]
pub use ecdsa::EcdsaKey;

#[cfg(feature = "server")]
mod ecdsa {
    use super::*;

    #[derive(Clone)]
    pub enum EcdsaKey {
        P256(Arc<p256::ecdsa::SigningKey>),
        P384(Arc<p384::ecdsa::SigningKey>),
    }

    impl std::fmt::Debug for EcdsaKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(match self {
                EcdsaKey::P256(_) => "EcdsaKey(P-256)",
                EcdsaKey::P384(_) => "EcdsaKey(P-384)",
            })
        }
    }

    impl EcdsaKey {
        pub fn from_der(key: &PrivateKeyDer<'_>) -> Result<Self, Error> {
            use p256::pkcs8::DecodePrivateKey;
            let bad = || Error::General("the certificate key must be an ECDSA P-256 or P-384 key (PKCS#8 or SEC1); RSA keys are not supported (certbot --key-type ecdsa)".into());
            match key {
                PrivateKeyDer::Pkcs8(k) => {
                    if let Ok(s) = p256::ecdsa::SigningKey::from_pkcs8_der(k.secret_pkcs8_der()) {
                        return Ok(EcdsaKey::P256(Arc::new(s)));
                    }
                    if let Ok(s) = p384::ecdsa::SigningKey::from_pkcs8_der(k.secret_pkcs8_der()) {
                        return Ok(EcdsaKey::P384(Arc::new(s)));
                    }
                    Err(bad())
                }
                PrivateKeyDer::Sec1(k) => {
                    if let Ok(s) = p256::SecretKey::from_sec1_der(k.secret_sec1_der()) {
                        return Ok(EcdsaKey::P256(Arc::new(s.into())));
                    }
                    if let Ok(s) = p384::SecretKey::from_sec1_der(k.secret_sec1_der()) {
                        return Ok(EcdsaKey::P384(Arc::new(s.into())));
                    }
                    Err(bad())
                }
                _ => Err(bad()),
            }
        }

        fn scheme(&self) -> SignatureScheme {
            match self {
                EcdsaKey::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
                EcdsaKey::P384(_) => SignatureScheme::ECDSA_NISTP384_SHA384,
            }
        }
    }

    impl SigningKey for EcdsaKey {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            offered.contains(&self.scheme()).then(|| Box::new(self.clone()) as Box<dyn Signer>)
        }
        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::ECDSA
        }
    }

    impl Signer for EcdsaKey {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
            use p256::ecdsa::signature::Signer as _;
            Ok(match self {
                EcdsaKey::P256(k) => {
                    let s: p256::ecdsa::Signature = k.sign(message);
                    s.to_der().as_bytes().to_vec()
                }
                EcdsaKey::P384(k) => {
                    let s: p384::ecdsa::Signature = k.sign(message);
                    s.to_der().as_bytes().to_vec()
                }
            })
        }
        fn scheme(&self) -> SignatureScheme {
            EcdsaKey::scheme(self)
        }
    }
}

#[derive(Debug)]
pub struct Keys;

pub static KEY_PROVIDER: &dyn KeyProvider = &Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        if let PrivateKeyDer::Pkcs8(k) = &key_der {
            if let Some(seed) = pki::mldsa87_seed_from_pkcs8(k.secret_pkcs8_der()) {
                return Ok(Arc::new(MlDsa87Key::from_seed(&seed)));
            }
        }
        #[cfg(feature = "server")]
        {
            return Ok(Arc::new(EcdsaKey::from_der(&key_der)?));
        }
        #[allow(unreachable_code)]
        Err(Error::General("only ML-DSA-87 private keys are supported".into()))
    }
}
