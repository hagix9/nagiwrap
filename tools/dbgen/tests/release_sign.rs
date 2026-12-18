//! Synthetic-key minisign `ED` signing and verification of distribution files.
//! These tests never create or touch production keys: the seed is synthetic
//! and the tool writes the TEST KEY warning in every signature.

use nagiwrap_dbgen::sign::TestKey;
use std::fs;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nagiwrap-dbgen")
}

#[test]
fn synthetic_key_signs_and_verifies_a_release_file_and_rejects_attacks() {
    let d = std::env::temp_dir().join(format!("nagiwrap-release-sign-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let file = d.join("SHA256SUMS");
    fs::write(&file, b"0123456789abcdef  ./nagiwrap\n").unwrap();
    let sig = d.join("SHA256SUMS.minisig");
    let pub_ok = d.join("release.pub");
    let pub_other = d.join("other.pub");
    fs::write(
        &pub_ok,
        format!(
            "{}\n",
            TestKey::derive("release", "test-seed-a").public_line()
        ),
    )
    .unwrap();
    fs::write(
        &pub_other,
        format!(
            "{}\n",
            TestKey::derive("release", "test-seed-b").public_line()
        ),
    )
    .unwrap();

    let r = Command::new(bin())
        .args(["sign-file-test", "--file"])
        .arg(&file)
        .args([
            "--label",
            "release",
            "--seed",
            "test-seed-a",
            "--comment",
            "synthetic test signature",
            "--out",
        ])
        .arg(&sig)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let sig_text = fs::read_to_string(&sig).unwrap();
    assert!(sig_text.contains("TEST KEY - never use it for a real DB"));

    let ok = Command::new(bin())
        .args(["verify-file", "--file"])
        .arg(&file)
        .args(["--sig"])
        .arg(&sig)
        .args(["--pub"])
        .arg(&pub_ok)
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "VERIFY=OK");

    // tampered file rejected
    let tampered = d.join("tampered");
    fs::write(&tampered, b"0123456789abcdef  ./nagiwrap\nx").unwrap();
    let bad = Command::new(bin())
        .args(["verify-file", "--file"])
        .arg(&tampered)
        .args(["--sig"])
        .arg(&sig)
        .args(["--pub"])
        .arg(&pub_ok)
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // wrong key (same seed, different label) rejected
    let wrong = Command::new(bin())
        .args(["verify-file", "--file"])
        .arg(&file)
        .args(["--sig"])
        .arg(&sig)
        .args(["--pub"])
        .arg(&pub_other)
        .output()
        .unwrap();
    assert!(!wrong.status.success());

    // foreign key signature rejected
    let foreign_sig = d.join("foreign.minisig");
    let rs = Command::new(bin())
        .args(["sign-file-test", "--file"])
        .arg(&file)
        .args([
            "--label",
            "release",
            "--seed",
            "test-seed-b",
            "--comment",
            "foreign test signature",
            "--out",
        ])
        .arg(&foreign_sig)
        .output()
        .unwrap();
    assert!(rs.status.success());
    let foreign = Command::new(bin())
        .args(["verify-file", "--file"])
        .arg(&file)
        .args(["--sig"])
        .arg(&foreign_sig)
        .args(["--pub"])
        .arg(&pub_ok)
        .output()
        .unwrap();
    assert!(!foreign.status.success());

    let _ = fs::remove_dir_all(&d);
}
