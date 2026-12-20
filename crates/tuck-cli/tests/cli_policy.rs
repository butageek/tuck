use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tuck-cli-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tuck-cli"))
        .args(args)
        .env("TUCK_PASSWORD", "pw")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn cli_password_value_is_not_scanned_as_overwrite_flag() {
    let dir = tmpdir("password-consumes-flag");
    let src = dir.join("a.txt");
    fs::write(&src, b"v1").unwrap();
    let (ok, _, err) = run(&["encrypt", src.to_str().unwrap()]);
    assert!(ok, "{err}");
    let enc = dir.join("a.txt.tuck");
    let before = fs::read(&enc).unwrap();
    // `--overwrite` here is the VALUE of --password, consumed exactly once:
    // it must not also act as the overwrite flag, so Fail applies.
    let (ok, _, err) = run(&[
        "encrypt",
        src.to_str().unwrap(),
        "--password",
        "--overwrite",
    ]);
    assert!(!ok, "value token acted as --overwrite flag");
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(fs::read(&enc).unwrap(), before, "existing .tuck clobbered");
    // An explicit --overwrite flag after the value still works.
    let (ok, _, err) = run(&[
        "encrypt",
        src.to_str().unwrap(),
        "--password",
        "--overwrite",
        "--overwrite",
    ]);
    assert!(ok, "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_fail_rename_overwrite() {
    let dir = tmpdir("policy");
    let src = dir.join("报告.pdf");
    fs::write(&src, b"v1").unwrap();
    let (ok, _, err) = run(&["encrypt", src.to_str().unwrap()]);
    assert!(ok, "{err}");
    // second encrypt, default Fail -> error, existing .tuck untouched
    let enc = dir.join("报告.pdf.tuck");
    let before = fs::read(&enc).unwrap();
    let (ok, _, err) = run(&["encrypt", src.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(fs::read(&enc).unwrap(), before);
    // rename encrypt
    let (ok, out, err) = run(&["encrypt", src.to_str().unwrap(), "--rename"]);
    assert!(ok, "{err}");
    assert!(out.contains("报告.pdf (1).tuck"), "{out}");
    assert_eq!(fs::read(&enc).unwrap(), before);
    // decrypt with existing target: Fail untouched, Rename keeps both
    fs::write(&src, b"keep").unwrap();
    let (ok, _, _) = run(&["decrypt", enc.to_str().unwrap()]);
    assert!(!ok);
    assert_eq!(fs::read(&src).unwrap(), b"keep");
    let (ok, out, err) = run(&["decrypt", enc.to_str().unwrap(), "--rename"]);
    assert!(ok, "{err}");
    assert!(out.contains("报告 (1).pdf"), "{out}");
    assert_eq!(fs::read(&src).unwrap(), b"keep");
    // overwrite decrypt replaces
    let (ok, _, err) = run(&["decrypt", enc.to_str().unwrap(), "--overwrite"]);
    assert!(ok, "{err}");
    assert_eq!(fs::read(&src).unwrap(), b"v1");
    let _ = fs::remove_dir_all(&dir);
}
