# kuro-update

Signed auto-update from GitHub Releases for Rust desktop and CLI apps. Used by
[omatsuri](https://github.com/sh1neiNouzen86/omatsuri) and
[akko-deck](https://github.com/sh1neiNouzen86/akko-deck).

## Guarantees

- `update.json` must carry a valid minisign signature from the key compiled into the app.
- The manifest names the app; another app's manifest is rejected.
- Only a strictly newer SemVer version is installed.
- Every downloaded asset is checked against the signed size and SHA-256.

## Install kinds

| Kind | Detection | Update |
|---|---|---|
| MSI | exe is in `%LOCALAPPDATA%\<msi_dir>` | `msiexec /passive` after the app exits |
| Portable | anything else | listed files are swapped in place |
| Store | exe is under `WindowsApps` | left to Microsoft Store |
| Dev | exe is under `target/debug` or `target/release` | never replaced |

## Use

```rust
const APP: kuro_update::App = kuro_update::App {
    name: "demo",
    repo: "owner/demo",
    version: env!("CARGO_PKG_VERSION"),
    public_key: "RW...",
    msi_dir: "Demo",
    files: &["demo.exe"],
    gui: "demo.exe",
};

// Background updates; exit when the callback fires.
APP.spawn_auto(Some(&[]), |version| quit_for(version));

// Manual.
if let Some(update) = APP.check()? {
    APP.install(&update, None)?;
}
```

Automatic updates are disabled by `set_auto_enabled(false)` or the
`KURO_UPDATE_DISABLE` environment variable.

## Releasing

```sh
cargo install --git https://github.com/sh1neiNouzen86/kuro-update --features release-tool
kuro-release keygen <dir>          # once; needs KURO_UPDATE_KEY_PASSWORD
kuro-release manifest demo 1.2.3 dist windows-x86_64-msi=demo-1.2.3-x64.msi
```

`manifest` reads the secret key from `KURO_UPDATE_KEY` and writes `update.json`,
`SHA256SUMS` and their `.minisig` signatures into the dist directory.
