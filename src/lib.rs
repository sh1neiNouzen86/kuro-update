//! Signed auto-update from GitHub Releases.
//!
//! Trust model: every release carries `update.json` and `update.json.minisig`.
//! The manifest is verified against a public key compiled into the app, names the
//! app and version it belongs to, and lists the SHA-256 and size of each asset.
//! Only a strictly newer SemVer version is ever installed.

mod apply;
mod manifest;

pub use manifest::{sha256_file, Asset, Manifest};

use semver::Version;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const MANIFEST_NAME: &str = "update.json";
pub const SIGNATURE_NAME: &str = "update.json.minisig";

const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_ASSET: u64 = 512 * 1024 * 1024;

/// Set once an install is in progress or scheduled in this process.
static INSTALLING: AtomicBool = AtomicBool::new(false);

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub(crate) fn err(context: &str, e: impl std::fmt::Display) -> Error {
    Error(format!("{context}: {e}"))
}

/// Static description of the application being updated.
#[derive(Debug, Clone, Copy)]
pub struct App {
    /// Manifest app name, also the preference directory name.
    pub name: &'static str,
    /// `owner/repo` on GitHub.
    pub repo: &'static str,
    /// Usually `env!("CARGO_PKG_VERSION")`.
    pub version: &'static str,
    /// Base64 minisign public key.
    pub public_key: &'static str,
    /// MSI install directory, relative to `%LOCALAPPDATA%`.
    pub msi_dir: &'static str,
    /// Files replaced by a portable update (with extension on Windows).
    pub files: &'static [&'static str],
    /// GUI executable that is stopped and restarted around an MSI update.
    pub gui: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallKind {
    Msi,
    Portable,
    /// MSIX package; the Microsoft Store owns updates.
    Store,
    /// Running from a Cargo target directory.
    Dev,
}

#[derive(Debug, Clone)]
pub struct Update {
    pub version: Version,
    pub kind: InstallKind,
    pub asset: Asset,
}

pub fn install_kind_of(exe: &Path, local_app_data: Option<&Path>, msi_dir: &str) -> InstallKind {
    let parts: Vec<String> = exe
        .to_string_lossy()
        .split(['/', '\\'])
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if parts.iter().any(|p| p == "windowsapps") {
        return InstallKind::Store;
    }
    if parts
        .windows(2)
        .any(|w| w[0] == "target" && (w[1] == "debug" || w[1] == "release"))
    {
        return InstallKind::Dev;
    }
    if let (Some(base), Some(dir)) = (local_app_data, exe.parent()) {
        let expected = base.join(msi_dir);
        if dir
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy())
        {
            return InstallKind::Msi;
        }
    }
    InstallKind::Portable
}

fn asset_key(kind: InstallKind) -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    match kind {
        InstallKind::Msi => format!("{os}-{arch}-msi"),
        _ => format!("{os}-{arch}-portable"),
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(600)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .user_agent(concat!("kuro-update/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn fetch(url: &str, limit: u64) -> Result<Vec<u8>> {
    let mut res = agent().get(url).call().map_err(|e| err(url, e))?;
    res.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| err(url, e))
}

impl App {
    pub fn install_kind(&self) -> InstallKind {
        let exe = std::env::current_exe().unwrap_or_default();
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        install_kind_of(&exe, local.as_deref(), self.msi_dir)
    }

    /// Returns the newer release for this install, if there is one.
    pub fn check(&self) -> Result<Option<Update>> {
        let base = format!("https://github.com/{}/releases/latest/download", self.repo);
        let body = fetch(&format!("{base}/{MANIFEST_NAME}"), MAX_MANIFEST)?;
        let sig = fetch(&format!("{base}/{SIGNATURE_NAME}"), MAX_MANIFEST)?;
        let manifest = Manifest::verify(&body, &sig, self.public_key)?;
        self.select(manifest, self.install_kind())
    }

    fn select(&self, manifest: Manifest, kind: InstallKind) -> Result<Option<Update>> {
        if manifest.app != self.name {
            return Err(Error(format!(
                "manifest is for '{}', not '{}'",
                manifest.app, self.name
            )));
        }
        let remote = Version::parse(&manifest.version).map_err(|e| err("manifest version", e))?;
        let current = Version::parse(self.version).map_err(|e| err("current version", e))?;
        if remote <= current {
            return Ok(None);
        }
        let key = asset_key(kind);
        let asset = manifest
            .assets
            .get(&key)
            .cloned()
            .ok_or_else(|| Error(format!("release {remote} has no asset for {key}")))?;
        Ok(Some(Update {
            version: remote,
            kind,
            asset,
        }))
    }

    /// Downloads the asset into a new private directory and verifies size and hash.
    pub fn download(&self, update: &Update) -> Result<PathBuf> {
        let asset = &update.asset;
        asset.validate()?;
        let url = format!(
            "https://github.com/{}/releases/download/v{}/{}",
            self.repo, update.version, asset.file
        );
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "{}-update-{}-{nanos}",
            self.name,
            std::process::id()
        ));
        std::fs::create_dir(&dir).map_err(|e| err("create download directory", e))?;
        let path = dir.join(&asset.file);

        let mut res = agent().get(&url).call().map_err(|e| err(&url, e))?;
        let mut reader = res
            .body_mut()
            .with_config()
            .limit(asset.size.min(MAX_ASSET) + 1)
            .reader();
        let mut out = std::fs::File::create(&path).map_err(|e| err("create download", e))?;
        std::io::copy(&mut reader, &mut out).map_err(|e| err("download", e))?;
        drop(out);
        asset.check_file(&path)?;
        Ok(path)
    }

    /// Downloads, verifies and installs `update`.
    ///
    /// The caller must exit afterwards. MSI installs run once this process is
    /// gone; portable installs are swapped in place. `relaunch` restarts the
    /// current executable with those arguments after exit.
    pub fn install(&self, update: &Update, relaunch: Option<&[&str]>) -> Result<()> {
        match update.kind {
            InstallKind::Store => Err(Error("updates are delivered by Microsoft Store".into())),
            InstallKind::Dev => Err(Error("development build; not replaced".into())),
            kind => {
                if INSTALLING.swap(true, Ordering::SeqCst) {
                    return Err(Error("an update is already being installed".into()));
                }
                let result = self
                    .download(update)
                    .and_then(|file| apply::apply(self, kind, &file, relaunch));
                if result.is_err() {
                    INSTALLING.store(false, Ordering::SeqCst);
                }
                result
            }
        }
    }

    fn state_file(&self, file: &str) -> Option<PathBuf> {
        let base = if cfg!(windows) {
            std::env::var_os("APPDATA").map(PathBuf::from)
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        }?;
        Some(base.join(self.name).join(file))
    }

    fn pref_file(&self) -> Option<PathBuf> {
        self.state_file("auto-update.off")
    }

    /// True if the automatic updater installed `version` within the last day.
    /// Stops a failing installer from causing an update/restart loop.
    fn recently_attempted(&self, version: &Version) -> bool {
        self.state_file("auto-update.last").is_some_and(|p| {
            let recent = p
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age < Duration::from_secs(24 * 60 * 60));
            recent && std::fs::read_to_string(&p).is_ok_and(|v| v == version.to_string())
        })
    }

    fn record_attempt(&self, version: &Version) {
        if let Some(path) = self.state_file("auto-update.last") {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(path, version.to_string());
        }
    }

    /// Automatic updates are on unless turned off by the user or `KURO_UPDATE_DISABLE`.
    pub fn auto_enabled(&self) -> bool {
        std::env::var_os("KURO_UPDATE_DISABLE").is_none()
            && !self.pref_file().is_some_and(|p| p.exists())
    }

    pub fn set_auto_enabled(&self, enabled: bool) -> Result<()> {
        let path = self
            .pref_file()
            .ok_or_else(|| Error("no config directory".into()))?;
        if enabled {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err("enable", e)),
                _ => Ok(()),
            }
        } else {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| err("disable", e))?;
            }
            std::fs::write(&path, b"").map_err(|e| err("disable", e))
        }
    }

    /// Checks shortly after start and then every six hours. `installed` is called
    /// once after an update is installed. With `relaunch` set, the app must then
    /// exit so it can be restarted; with `None` the update applies on next start.
    pub fn spawn_auto(
        self,
        relaunch: Option<&'static [&'static str]>,
        installed: impl Fn(&Version) + Send + 'static,
    ) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(10));
            loop {
                if self.auto_enabled()
                    && matches!(
                        self.install_kind(),
                        InstallKind::Msi | InstallKind::Portable
                    )
                {
                    if let Ok(Some(update)) = self.check() {
                        if !self.recently_attempted(&update.version)
                            && self.install(&update, relaunch).is_ok()
                        {
                            self.record_attempt(&update.version);
                            installed(&update.version);
                            return;
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(6 * 60 * 60));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: App = App {
        name: "demo",
        repo: "o/demo",
        version: "1.2.0",
        public_key: "",
        msi_dir: "Demo",
        files: &[],
        gui: "demo.exe",
    };

    fn manifest(app: &str, version: &str) -> Manifest {
        let asset = Asset {
            file: "demo.bin".into(),
            sha256: "0".repeat(64),
            size: 1,
        };
        Manifest {
            app: app.into(),
            version: version.into(),
            assets: [(asset_key(InstallKind::Portable), asset)].into(),
        }
    }

    #[test]
    fn only_strictly_newer_versions_are_offered() {
        for v in ["1.1.9", "1.2.0", "1.2.0-rc.1"] {
            assert!(APP
                .select(manifest("demo", v), InstallKind::Portable)
                .unwrap()
                .is_none());
        }
        assert!(APP
            .select(manifest("demo", "1.10.0"), InstallKind::Portable)
            .unwrap()
            .is_some());
    }

    #[test]
    fn another_apps_manifest_is_rejected() {
        assert!(APP
            .select(manifest("other", "9.0.0"), InstallKind::Portable)
            .is_err());
    }

    #[test]
    fn install_kind_detection() {
        let base = Path::new("C:/Users/u/AppData/Local");
        let kind = |p: &str| install_kind_of(Path::new(p), Some(base), "Demo");
        assert_eq!(
            install_kind_of(&base.join("Demo").join("demo.exe"), Some(base), "Demo"),
            InstallKind::Msi
        );
        assert_eq!(kind("D:/tools/demo.exe"), InstallKind::Portable);
        assert_eq!(kind("D:/src/target/release/demo.exe"), InstallKind::Dev);
        assert_eq!(
            kind("C:/Program Files/WindowsApps/x/demo.exe"),
            InstallKind::Store
        );
    }
}
