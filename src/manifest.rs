use crate::{err, Error, Result};
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    /// Release asset file name (no directories).
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub app: String,
    pub version: String,
    /// Keyed by `{os}-{arch}-{msi|portable}`.
    pub assets: BTreeMap<String, Asset>,
}

pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path).map_err(|e| err("open", e))?;
    let mut hasher = Sha256::new();
    let size = std::io::copy(&mut file, &mut hasher).map_err(|e| err("hash", e))?;
    let hex = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((hex, size))
}

impl Asset {
    pub(crate) fn validate(&self) -> Result<()> {
        let plain = !self.file.is_empty()
            && !self.file.starts_with('.')
            && self
                .file
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.+".contains(c));
        if plain {
            Ok(())
        } else {
            Err(Error(format!("invalid asset name '{}'", self.file)))
        }
    }

    pub(crate) fn check_file(&self, path: &Path) -> Result<()> {
        let (sha256, size) = sha256_file(path)?;
        if size != self.size || !sha256.eq_ignore_ascii_case(&self.sha256) {
            return Err(Error(format!("{}: size or SHA-256 mismatch", self.file)));
        }
        Ok(())
    }
}

impl Manifest {
    /// Parses `body` only after its minisign signature verifies.
    pub fn verify(body: &[u8], signature: &[u8], public_key: &str) -> Result<Self> {
        let key = PublicKey::from_base64(public_key).map_err(|e| err("public key", e))?;
        let text = std::str::from_utf8(signature).map_err(|e| err("signature", e))?;
        let sig = Signature::decode(text).map_err(|e| err("signature", e))?;
        key.verify(body, &sig, false)
            .map_err(|e| err("manifest signature rejected", e))?;
        serde_json::from_slice(body).map_err(|e| err("manifest", e))
    }
}
