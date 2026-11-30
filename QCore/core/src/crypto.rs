use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, KeyExport, MlDsa87, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{path::{Path, PathBuf}, sync::Arc};
use tokio::fs;
use zeroize::{Zeroize, Zeroizing};

const AUTH_CONTEXT: &[u8] = b"QCtrl/v1/auth";
const CMD_CONTEXT: &[u8] = b"QNyx/v1/command";
pub const ML_DSA_87_PUB_SIZE: usize = 2592;
#[allow(dead_code)]
pub const ML_DSA_87_SIG_SIZE: usize = 4627;

pub type SecretKey = Zeroizing<Vec<u8>>;

fn hash_pubkey(pk: &[u8]) -> String { hex::encode(Sha256::digest(pk)) }

fn sign_raw(sk:&[u8],msg:&[u8],ctx:&[u8])->Result<Vec<u8>>{
    let mut exp=ExpandedSigningKeyBytes::<MlDsa87>::try_from(sk).map_err(|_|anyhow!("invalid ML-DSA private key"))?;
    #[allow(deprecated)] let key=ExpandedSigningKey::<MlDsa87>::from_expanded(&exp);
    exp.as_mut_slice().zeroize();
    Ok(key.sign_deterministic(msg,ctx).map_err(|_|anyhow!("signing failed"))?.encode().to_vec())
}
pub fn rotation_signed_bytes(target:&[u8],old:&[u8],new:&[u8])->Vec<u8>{
    format!("QNyx/v1/rotate-controller\n{}\n{}\n{}",hash_pubkey(target),hash_pubkey(old),hash_pubkey(new)).into_bytes()
}
pub fn command_signed_bytes(target:&[u8],payload:&[u8])->Vec<u8>{
    let mut m=format!("QNyx/v1/command\n{}\n",hash_pubkey(target)).into_bytes(); m.extend_from_slice(payload); m
}

#[derive(Clone)]
pub struct ControllerIdentity { pub secret: Arc<SecretKey>, pub public: Vec<u8>, pub path: PathBuf, pub seed: Option<Arc<Zeroizing<[u8; 32]>>> }
impl ControllerIdentity {
    pub async fn load_or_create(dir:&Path)->Result<Self>{
        fs::create_dir_all(dir).await?;
        let privp=dir.join("controller.priv"); let pubp=dir.join("controller.pub"); let seedp=dir.join("controller.seed");
        if fs::try_exists(&seedp).await? {
            let raw=fs::read(&seedp).await?;
            if raw.len()!=32 { bail!("controller seed must be exactly 32 bytes") }
            let mut seed_bytes=[0u8;32]; seed_bytes.copy_from_slice(&raw);
            let seed=Zeroizing::new(seed_bytes);
            let sk=SigningKey::<MlDsa87>::from_seed((&*seed).into());
            let pk=<SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode().to_vec();
            #[allow(deprecated)] let mut exp=sk.expanded_key().to_expanded();
            let secret=Zeroizing::new(exp.as_slice().to_vec()); exp.as_mut_slice().zeroize();
            fs::write(&pubp,&pk).await?; fs::write(&privp,&*secret).await?;
            set_private_permissions(&seedp).await?; set_private_permissions(&privp).await?;
            return Ok(Self{secret:Arc::new(secret),public:pk,path:dir.to_path_buf(),seed:Some(Arc::new(seed))});
        }
        if fs::try_exists(&privp).await? && fs::try_exists(&pubp).await? {
            let sk=Zeroizing::new(fs::read(&privp).await?); let pk=fs::read(&pubp).await?;
            if pk.len()!=ML_DSA_87_PUB_SIZE { bail!("controller public key has unexpected size") }
            
            
            return Ok(Self{secret:Arc::new(sk),public:pk,path:dir.to_path_buf(),seed:None});
        }
        let sk=<SigningKey<MlDsa87> as ml_dsa::Generate>::try_generate().map_err(|_|anyhow!("OS RNG failed"))?;
        let mut seed_export=KeyExport::to_bytes(&sk); let mut seed_bytes=[0u8;32]; seed_bytes.copy_from_slice(seed_export.as_slice()); seed_export.as_mut_slice().zeroize();
        let seed=Zeroizing::new(seed_bytes);
        let pk=<SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode().to_vec();
        #[allow(deprecated)] let mut exp=sk.expanded_key().to_expanded();
        let secret=Zeroizing::new(exp.as_slice().to_vec()); exp.as_mut_slice().zeroize();
        fs::write(&pubp,&pk).await?; fs::write(&privp,&*secret).await?; fs::write(&seedp,&*seed).await?;
        set_private_permissions(&privp).await?; set_private_permissions(&seedp).await?;
        Ok(Self{secret:Arc::new(secret),public:pk,path:dir.to_path_buf(),seed:Some(Arc::new(seed))})
    }
    pub async fn restore_seed(dir:&Path, bytes:&[u8])->Result<()> {
        if bytes.len()!=32 { bail!("ML-DSA-87 seed must be exactly 32 bytes") }
        fs::create_dir_all(dir).await?;
        let mut seed_bytes=[0u8;32]; seed_bytes.copy_from_slice(bytes); let seed=Zeroizing::new(seed_bytes);
        let sk=SigningKey::<MlDsa87>::from_seed((&*seed).into());
        let pk=<SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode().to_vec();
        #[allow(deprecated)] let mut exp=sk.expanded_key().to_expanded();
        let secret=Zeroizing::new(exp.as_slice().to_vec()); exp.as_mut_slice().zeroize();
        let seedp=dir.join("controller.seed"); let privp=dir.join("controller.priv"); let pubp=dir.join("controller.pub");
        fs::write(&seedp,&*seed).await?; fs::write(&privp,&*secret).await?; fs::write(&pubp,&pk).await?;
        set_private_permissions(&seedp).await?; set_private_permissions(&privp).await?;
        Ok(())
    }
    pub fn generate(dir:&Path)->Result<Self>{
        let sk=<SigningKey<MlDsa87> as ml_dsa::Generate>::try_generate().map_err(|_|anyhow!("OS RNG failed"))?;
        let mut seed_export=KeyExport::to_bytes(&sk); let mut seed_bytes=[0u8;32]; seed_bytes.copy_from_slice(seed_export.as_slice()); seed_export.as_mut_slice().zeroize();
        let seed=Zeroizing::new(seed_bytes);
        let pk=<SigningKey<MlDsa87> as AsRef<VerifyingKey<MlDsa87>>>::as_ref(&sk).encode().to_vec();
        #[allow(deprecated)] let mut exp=sk.expanded_key().to_expanded();
        let secret=Zeroizing::new(exp.as_slice().to_vec()); exp.as_mut_slice().zeroize();
        Ok(Self{secret:Arc::new(secret),public:pk,path:dir.to_path_buf(),seed:Some(Arc::new(seed))})
    }
    pub async fn stage(&self)->Result<PathBuf>{
        let seed=self.seed.as_ref().ok_or_else(||anyhow!("a staged identity needs a seed"))?;
        let p=self.path.join("controller.next.seed");
        fs::write(&p,seed.as_slice()).await?; set_private_permissions(&p).await?;
        Ok(p)
    }
    pub async fn retire(&self)->Result<PathBuf>{
        let seed=self.seed.as_ref().ok_or_else(||anyhow!("This controller identity predates seed backups, so it cannot be retired safely. Create a fresh identity first."))?;
        let ts=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0,|d|d.as_secs());
        let p=self.path.join(format!("controller.retired-{ts}-{}.seed",&self.fingerprint()[..16]));
        fs::write(&p,seed.as_slice()).await?; set_private_permissions(&p).await?;
        Ok(p)
    }
    pub fn sign_rotation(&self,target_b64:&str,old:&[u8])->Result<String>{
        let target=B64.decode(target_b64.trim()).map_err(|e|anyhow!("daemon key is not valid base64 ({e})"))?;
        if target.len()!=ML_DSA_87_PUB_SIZE { bail!("daemon key has unexpected size") }
        Ok(B64.encode(sign_raw(&self.secret,&rotation_signed_bytes(&target,old,&self.public),CMD_CONTEXT)?))
    }
    pub fn seed_bytes(&self)->Result<Vec<u8>> { self.seed.as_ref().map(|s|s.as_slice().to_vec()).ok_or_else(||anyhow!("This controller identity predates seed backups. Create a fresh identity before exporting a 32-byte seed backup.")) }
    pub fn public_b64(&self)->String{B64.encode(&self.public)}
    pub fn fingerprint(&self)->String{hash_pubkey(&self.public)}
    pub fn sign_command(&self,target:&[u8],payload:&[u8])->Result<Vec<u8>>{ sign_raw(&self.secret,&command_signed_bytes(target,payload),CMD_CONTEXT) }
    pub fn sign_auth(&self,purpose:&str,cid:&str,nonce:&str)->Result<Vec<u8>>{
        let msg=format!("QCtrl/v1/mldsa-auth\n{purpose}\n{}\n{cid}\n{nonce}",hash_pubkey(&self.public));
        sign_raw(&self.secret,msg.as_bytes(),AUTH_CONTEXT)
    }
}

async fn set_private_permissions(path:&Path)->Result<()> {
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?; }
    Ok(())
}
