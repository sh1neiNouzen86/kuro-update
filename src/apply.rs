use crate::{err, App, Error, InstallKind, Result};
use std::path::{Path, PathBuf};

pub(crate) fn apply(
    app: &App,
    kind: InstallKind,
    package: &Path,
    relaunch: Option<&[&str]>,
) -> Result<()> {
    let exe = std::env::current_exe().map_err(|e| err("current exe", e))?;
    let dir = exe
        .parent()
        .ok_or_else(|| Error("executable has no directory".into()))?;
    match kind {
        InstallKind::Msi => run_after_exit(app, dir, Some(package), &exe, relaunch),
        _ => {
            replace_files(app, dir, &exe, package)?;
            if let Some(download) = package.parent() {
                let _ = std::fs::remove_dir_all(download);
            }
            match relaunch {
                Some(_) => run_after_exit(app, dir, None, &exe, relaunch),
                None => Ok(()),
            }
        }
    }
}

/// Extracts the listed files next to the package, then swaps them into `dir`.
fn replace_files(app: &App, dir: &Path, exe: &Path, package: &Path) -> Result<()> {
    let stage = package
        .parent()
        .ok_or_else(|| Error("package has no directory".into()))?
        .join("stage");
    std::fs::create_dir(&stage).map_err(|e| err("stage", e))?;
    extract(package, &stage, app.files)?;

    let exe_name = exe.file_name().unwrap_or_default();
    if !app.files.iter().any(|n| exe_name.eq_ignore_ascii_case(n)) {
        return Err(Error(format!(
            "executable was renamed; expected one of {:?}",
            app.files
        )));
    }
    for name in app.files {
        let fresh = stage.join(name);
        if !fresh.is_file() || exe_name.eq_ignore_ascii_case(name) {
            continue;
        }
        swap(&fresh, &dir.join(name))?;
    }
    // The running executable goes last so a failure above leaves it untouched.
    if let Some(fresh) = app
        .files
        .iter()
        .find(|n| exe_name.eq_ignore_ascii_case(n))
        .map(|n| stage.join(n))
        .filter(|p| p.is_file())
    {
        self_replace::self_replace(&fresh).map_err(|e| err("replace executable", e))?;
    }
    Ok(())
}

fn swap(fresh: &Path, target: &Path) -> Result<()> {
    let mut old = target.as_os_str().to_owned();
    old.push(".old");
    let old = PathBuf::from(old);
    let _ = std::fs::remove_file(&old);
    let existed = target.exists();
    if existed {
        std::fs::rename(target, &old).map_err(|e| err("move old file", e))?;
    }
    if let Err(e) = std::fs::copy(fresh, target) {
        if existed {
            let _ = std::fs::rename(&old, target);
        }
        return Err(err("install file", e));
    }
    let _ = std::fs::remove_file(&old);
    Ok(())
}

#[cfg(windows)]
fn extract(package: &Path, stage: &Path, files: &[&str]) -> Result<()> {
    let file = std::fs::File::open(package).map_err(|e| err("open package", e))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| err("read package", e))?;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| err("read package", e))?;
        let name = entry.name().trim_start_matches("./").to_string();
        // Only exact top-level names from the app's own list are written.
        if let Some(wanted) = files.iter().find(|f| **f == name) {
            let mut out =
                std::fs::File::create(stage.join(wanted)).map_err(|e| err("extract", e))?;
            std::io::copy(&mut entry, &mut out).map_err(|e| err("extract", e))?;
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn extract(package: &Path, stage: &Path, files: &[&str]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let file = std::fs::File::open(package).map_err(|e| err("open package", e))?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in tar.entries().map_err(|e| err("read package", e))? {
        let mut entry = entry.map_err(|e| err("read package", e))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = entry
            .path()
            .map_err(|e| err("read package", e))?
            .to_string_lossy()
            .trim_start_matches("./")
            .to_string();
        if let Some(wanted) = files.iter().find(|f| **f == name) {
            let path = stage.join(wanted);
            let mut out = std::fs::File::create(&path).map_err(|e| err("extract", e))?;
            std::io::copy(&mut entry, &mut out).map_err(|e| err("extract", e))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| err("permissions", e))?;
        }
    }
    Ok(())
}

/// PowerShell single-quoted literal.
#[cfg(windows)]
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Detached helper: waits for this process, optionally runs the MSI, restarts.
#[cfg(windows)]
fn run_after_exit(
    app: &App,
    dir: &Path,
    msi: Option<&Path>,
    exe: &Path,
    relaunch: Option<&[&str]>,
) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut script = format!(
        "Wait-Process -Id {} -ErrorAction SilentlyContinue;",
        std::process::id()
    );
    let gui = dir.join(app.gui);
    let restart_self = relaunch.map(|args| {
        let mut s = format!("Start-Process -FilePath {}", quote(&exe.to_string_lossy()));
        if !args.is_empty() {
            let list: Vec<String> = args.iter().map(|a| quote(a)).collect();
            s.push_str(&format!(" -ArgumentList {}", list.join(",")));
        }
        s
    });
    if let Some(msi) = msi {
        let gui_q = quote(&gui.to_string_lossy());
        script.push_str(&format!(
            "$g=@(Get-Process -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -eq {gui_q} }});\
             $g | Stop-Process -Force; $g | Wait-Process -ErrorAction SilentlyContinue;"
        ));
        let arg = quote(&format!("\"{}\"", msi.to_string_lossy()));
        script.push_str(&format!(
            "Start-Process msiexec.exe -ArgumentList '/i',{arg},'/passive','/norestart' -Wait;"
        ));
        if let Some(download) = msi.parent() {
            script.push_str(&format!(
                "Remove-Item -LiteralPath {} -Recurse -Force -ErrorAction SilentlyContinue;",
                quote(&download.to_string_lossy())
            ));
        }
        match restart_self {
            Some(cmd) => script.push_str(&cmd),
            None => script.push_str(&format!("if ($g.Count) {{ Start-Process -FilePath {gui_q} }}")),
        }
    } else if let Some(cmd) = restart_self {
        script.push_str(&cmd);
    }

    std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        // Do not hold the install directory or the caller's pipes open.
        .current_dir(std::env::temp_dir())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| err("start update helper", e))
}

#[cfg(not(windows))]
fn run_after_exit(
    _app: &App,
    _dir: &Path,
    _msi: Option<&Path>,
    exe: &Path,
    relaunch: Option<&[&str]>,
) -> Result<()> {
    match relaunch {
        Some(args) => std::process::Command::new(exe)
            .args(args)
            .spawn()
            .map(|_| ())
            .map_err(|e| err("restart", e)),
        None => Ok(()),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn portable_update_replaces_only_listed_files() {
        let root = std::env::temp_dir().join(format!("kuro-apply-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (install, download) = (root.join("install"), root.join("download"));
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(&download).unwrap();
        std::fs::write(install.join("lib.dll"), b"old").unwrap();
        let package = download.join("p.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&package).unwrap());
        for (name, body) in [("./lib.dll", "new"), ("../evil.dll", "no"), ("extra.txt", "no")] {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();

        let app = App {
            name: "t",
            repo: "o/t",
            version: "0.0.0",
            public_key: "",
            msi_dir: "T",
            files: &["lib.dll", "t.exe"],
            gui: "t.exe",
        };
        replace_files(&app, &install, &install.join("t.exe"), &package).unwrap();
        assert_eq!(std::fs::read(install.join("lib.dll")).unwrap(), b"new");
        assert!(!install.join("extra.txt").exists());
        assert!(!root.join("evil.dll").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
