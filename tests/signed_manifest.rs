#![cfg(feature = "release-tool")]

use kuro_update::Manifest;
use std::process::Command;

#[test]
fn release_tool_output_verifies_and_tampering_is_rejected() {
    let root = std::env::temp_dir().join(format!("kuro-sign-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (keys, dist) = (root.join("keys"), root.join("dist"));
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(dist.join("a.zip"), b"payload").unwrap();
    let tool = env!("CARGO_BIN_EXE_kuro-release");

    let out = Command::new(tool)
        .args(["keygen", keys.to_str().unwrap()])
        .env("KURO_UPDATE_KEY_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(out.status.success());
    let public = String::from_utf8(out.stdout).unwrap().trim().to_string();

    let status = Command::new(tool)
        .args(["manifest", "demo", "1.0.0", dist.to_str().unwrap()])
        .arg("windows-x86_64-portable=a.zip")
        .env("KURO_UPDATE_KEY_PASSWORD", "test")
        .env(
            "KURO_UPDATE_KEY",
            std::fs::read_to_string(keys.join("kuro-update.key")).unwrap(),
        )
        .status()
        .unwrap();
    assert!(status.success());

    let mut body = std::fs::read(dist.join("update.json")).unwrap();
    let sig = std::fs::read(dist.join("update.json.minisig")).unwrap();
    assert_eq!(Manifest::verify(&body, &sig, &public).unwrap().version, "1.0.0");
    let at = body.iter().position(|b| *b == b'1').unwrap();
    body[at] = b'9';
    assert!(Manifest::verify(&body, &sig, &public).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}
