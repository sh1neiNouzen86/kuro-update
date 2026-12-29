//! Release-side tool: key generation and signed update manifests.

use kuro_update::{sha256_file, Asset, Manifest, MANIFEST_NAME, SIGNATURE_NAME};
use minisign::{KeyPair, SecretKey, SecretKeyBox};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "usage:
  kuro-release keygen <dir>
  kuro-release manifest <app> <version> <dist-dir> <target>=<file>...
  kuro-release verify <public-key> <file> <signature-file>
env: KURO_UPDATE_KEY_PASSWORD, KURO_UPDATE_KEY (secret key file contents)";

fn password() -> Res<String> {
    let p = std::env::var("KURO_UPDATE_KEY_PASSWORD")
        .map_err(|_| "KURO_UPDATE_KEY_PASSWORD is not set")?;
    Ok(p)
}

fn secret_key() -> Res<SecretKey> {
    let text = std::env::var("KURO_UPDATE_KEY").map_err(|_| "KURO_UPDATE_KEY is not set")?;
    let key = SecretKeyBox::from_string(&text)?.into_secret_key(Some(password()?))?;
    Ok(key)
}

fn sign(key: &SecretKey, path: &Path, signature: &Path) -> Res<()> {
    let data = std::fs::read(path)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let sig = minisign::sign(None, key, data.as_slice(), Some(&name), None)?;
    std::fs::write(signature, sig.into_string())?;
    Ok(())
}

fn keygen(dir: &Path) -> Res<()> {
    std::fs::create_dir_all(dir)?;
    let secret = dir.join("kuro-update.key");
    if secret.exists() {
        return Err(format!("{} already exists", secret.display()).into());
    }
    let pair = KeyPair::generate_encrypted_keypair(Some(password()?))?;
    std::fs::write(&secret, pair.sk.to_box(None)?.to_string())?;
    let public = pair.pk.to_base64();
    std::fs::write(dir.join("kuro-update.pub"), &public)?;
    println!("{public}");
    Ok(())
}

fn manifest(app: &str, version: &str, dist: &Path, entries: &[String]) -> Res<()> {
    let key = secret_key()?;
    let version = semver::Version::parse(version)?.to_string();
    let mut assets = BTreeMap::new();
    for entry in entries {
        let (target, file) = entry.split_once('=').ok_or(USAGE)?;
        let (sha256, size) = sha256_file(&dist.join(file))?;
        let asset = Asset {
            file: file.to_string(),
            sha256,
            size,
        };
        assets.insert(target.to_string(), asset);
    }
    let path: PathBuf = dist.join(MANIFEST_NAME);
    let manifest = Manifest {
        app: app.to_string(),
        version,
        assets,
    };
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest)?)?;
    sign(&key, &path, &dist.join(SIGNATURE_NAME))?;

    // Checksums for every file in the release, for manual verification.
    let mut names: Vec<String> = std::fs::read_dir(dist)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with("SHA256SUMS"))
        .collect();
    names.sort();
    let mut sums = String::new();
    for name in names {
        sums.push_str(&format!("{}  {name}\n", sha256_file(&dist.join(&name))?.0));
    }
    let sums_path = dist.join("SHA256SUMS");
    std::fs::write(&sums_path, sums)?;
    sign(&key, &sums_path, &dist.join("SHA256SUMS.minisig"))?;
    Ok(())
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", dir] => keygen(Path::new(dir)),
        ["manifest", app, version, dist, _, ..] => {
            manifest(app, version, Path::new(dist), &args[4..])
        }
        ["verify", public, file, signature] => {
            let body = std::fs::read(file)?;
            let sig = std::fs::read(signature)?;
            let m = Manifest::verify(&body, &sig, public)?;
            println!("OK {} {} ({} assets)", m.app, m.version, m.assets.len());
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
