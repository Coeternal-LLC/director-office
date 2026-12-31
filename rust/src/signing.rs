use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};
use ssh_key::{
    Algorithm, HashAlg, PrivateKey, PublicKey, SshSig,
    private::{Ed25519Keypair, KeypairData},
};
use zeroize::Zeroizing;

pub const NAMESPACE: &str = "coeternal-company";
pub const OPERATOR_NAMESPACE: &str = "coeternal-operator";
pub const ED25519: &str = "ssh-ed25519";
pub const SLH_DSA: &str = "slh-dsa-sha2-128s";
pub const ALGS: [&str; 2] = [ED25519, SLH_DSA];
pub type SlhKey = SigningKey<Sha2_128s>;

#[derive(Clone, Serialize, Deserialize)]
pub struct Key {
    pub alg: String,
    pub public_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Signature {
    pub alg: String,
    pub public_key: String,
    pub sig: String,
}

pub struct Signer {
    ed: PrivateKey,
    slh: SlhKey,
}

impl Signer {
    pub fn new(seed: &[u8], slh: SlhKey) -> Result<Self> {
        let seed = seed.try_into().context("ed25519 seed must be 32 bytes")?;
        let ed = PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(seed)), "")?;
        Ok(Self { ed, slh })
    }

    pub fn public_keys(&self) -> Result<[Key; 2]> {
        Ok([
            Key {
                alg: ED25519.into(),
                public_key: self.ed.public_key().to_openssh()?,
            },
            Key {
                alg: SLH_DSA.into(),
                public_key: STANDARD.encode(self.slh.as_ref().to_bytes()),
            },
        ])
    }

    pub fn sign(&self, message: &str, namespace: &str) -> Result<[Signature; 2]> {
        let [ed, slh] = self.public_keys()?;
        let ssh = self
            .ed
            .sign(namespace, HashAlg::Sha512, message.as_bytes())?;
        let pem = ssh.to_pem(ssh_key::LineEnding::LF)?;
        // OpenSSH and the Go office wrap the base64 payload at 70 characters.
        let payload: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let mut armored = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for chunk in payload.as_bytes().chunks(70) {
            armored.push_str(std::str::from_utf8(chunk)?);
            armored.push('\n');
        }
        armored.push_str("-----END SSH SIGNATURE-----\n");
        let mut randomness = [0; 16];
        getrandom::fill(&mut randomness)?;
        let signature = self
            .slh
            .try_sign_with_context(message.as_bytes(), namespace.as_bytes(), Some(&randomness))
            .context("SLH-DSA signing failed")?;
        Ok([
            Signature {
                alg: ed.alg,
                public_key: ed.public_key,
                sig: armored,
            },
            Signature {
                alg: slh.alg,
                public_key: slh.public_key,
                sig: STANDARD.encode(signature.to_bytes()),
            },
        ])
    }
}

pub fn new_slh_key() -> SlhKey {
    SlhKey::new(&mut rand_core::UnwrapErr(getrandom::SysRng))
}

fn load_slh(path: &Path) -> Result<Option<SlhKey>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o177 == 0,
        "expected a private regular signing key"
    );
    let file = fs::File::open(path)?;
    let opened = file.metadata()?;
    ensure!(
        (meta.dev(), meta.ino()) == (opened.dev(), opened.ino())
            && opened.mode() & 0o177 == 0
            && opened.nlink() == 1,
        "signing key changed while opening"
    );
    let mut raw = Zeroizing::new(Vec::new());
    file.take(4097).read_to_end(&mut raw)?;
    let key = SlhKey::try_from(raw.as_slice()).context("invalid raw SLH-DSA signing key")?;
    Ok(Some(key))
}

pub fn load_or_create_slh(path: &Path) -> Result<SlhKey> {
    let parent = path
        .parent()
        .filter(|part| !part.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    let dir = fs::symlink_metadata(parent)?;
    ensure!(
        dir.is_dir() && dir.mode() & 0o077 == 0,
        "expected a private signing key directory"
    );
    if let Some(key) = load_slh(path)? {
        return Ok(key);
    }
    let key = new_slh_key();
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    let raw = Zeroizing::new(key.to_vec());
    temp.write_all(&raw)?;
    temp.as_file().sync_all()?;
    match temp.persist_noclobber(path) {
        Ok(_) => {
            fs::File::open(parent)?.sync_all()?;
            Ok(key)
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            load_slh(path)?.context("signing key disappeared")
        }
        Err(error) => Err(error.error.into()),
    }
}

pub fn verify(signature: &Signature, namespace: &str, message: &str) -> Result<()> {
    ensure!(
        !signature.alg.is_empty() && !signature.public_key.is_empty() && !signature.sig.is_empty(),
        "incomplete signature"
    );
    match signature.alg.as_str() {
        ED25519 => {
            let public = PublicKey::from_openssh(signature.public_key.trim())?;
            ensure!(
                public.algorithm() == Algorithm::Ed25519,
                "sshsig: not an ssh-ed25519 key line"
            );
            let signed = SshSig::from_pem(signature.sig.trim().as_bytes())?;
            ensure!(
                signed.hash_alg() == HashAlg::Sha512,
                "sshsig: unsupported hash"
            );
            public.verify(namespace, message.as_bytes(), &signed)?;
        }
        SLH_DSA => {
            let public = STANDARD.decode(&signature.public_key)?;
            let public = VerifyingKey::<Sha2_128s>::try_from(public.as_slice())?;
            let signed = STANDARD.decode(&signature.sig)?;
            let signed = slh_dsa::Signature::try_from(signed.as_slice())?;
            public
                .try_verify_with_context(message.as_bytes(), namespace.as_bytes(), &signed)
                .context("slh-dsa: signature invalid")?;
        }
        alg => bail!("unknown algorithm {alg:?}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn key_is_stable_private_and_not_accepted_through_aliases() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("keys");
        let key = dir.join("test.slh");
        let public = load_or_create_slh(&key)?.as_ref().to_bytes();
        assert_eq!(load_or_create_slh(&key)?.as_ref().to_bytes(), public);
        assert_eq!(fs::metadata(&key)?.mode() & 0o177, 0);

        symlink(&key, dir.join("alias"))?;
        assert!(load_or_create_slh(&dir.join("alias")).is_err());
        symlink(&dir, tmp.path().join("alias-dir"))?;
        assert!(load_or_create_slh(&tmp.path().join("alias-dir/test.slh")).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640))?;
        assert!(load_or_create_slh(&key).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert!(load_or_create_slh(&key).is_err());
        Ok(())
    }
}
