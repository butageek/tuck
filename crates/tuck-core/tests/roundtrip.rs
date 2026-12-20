use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use tuck_core::{
    decrypt_path, decrypt_path_with_policy, encrypt_path, encrypt_path_with_policy, inspect_tuck,
    next_free_path, ConflictPolicy, Error, CHUNK_SIZE, TEST_PARAMS,
};

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tuck-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic pseudo-random bytes (LCG), no extra dev-deps.
fn patterned(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(1);
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

fn encrypt(src: &Path, pw: &[u8]) -> Result<PathBuf, Error> {
    encrypt_path(src, pw, false, TEST_PARAMS, &AtomicBool::new(false), |_| {})
}
fn decrypt(src: &Path, pw: &[u8]) -> Result<PathBuf, Error> {
    decrypt_path(src, pw, false, &AtomicBool::new(false), |_| {})
}
fn leftovers(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n.contains(".tuck-tmp"))
        .collect();
    names.sort();
    names
}

#[test]
fn empty_file_roundtrip() {
    let dir = tmpdir("empty-file");
    let src = dir.join("empty.bin");
    fs::write(&src, b"").unwrap();
    let enc = encrypt(&src, b"pw123").unwrap();
    assert_eq!(enc, dir.join("empty.bin.tuck"));
    assert!(src.exists(), "source must be kept");
    fs::remove_file(&src).unwrap();
    let out = decrypt(&enc, b"pw123").unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn single_file_binary_roundtrip_and_source_unchanged() {
    let dir = tmpdir("file");
    let data = patterned(100_000, 7);
    let src = dir.join("report.pdf");
    fs::write(&src, &data).unwrap();
    let enc = encrypt(&src, b"secret").unwrap();
    assert_eq!(fs::read(&src).unwrap(), data, "source modified by encrypt");
    fs::remove_file(&src).unwrap();
    let out = decrypt(&enc, b"secret").unwrap();
    assert_eq!(out, dir.join("report.pdf"));
    assert_eq!(fs::read(&out).unwrap(), data);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_chunk_large_file() {
    let dir = tmpdir("large");
    let data = patterned(CHUNK_SIZE * 3 + 12345, 42);
    let src = dir.join("big.dat");
    fs::write(&src, &data).unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    let out = decrypt(&enc, b"pw").unwrap();
    assert_eq!(fs::read(&out).unwrap(), data);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unicode_nested_folder_roundtrip() {
    let dir = tmpdir("unicode");
    let root = dir.join("文档资料");
    fs::create_dir_all(root.join("子目录/深层/更深")).unwrap();
    fs::create_dir_all(root.join("空文件夹")).unwrap();
    fs::write(root.join("说明.txt"), "你好世界".as_bytes()).unwrap();
    fs::write(root.join("子目录/数据.bin"), patterned(70_000, 9)).unwrap();
    fs::write(root.join("子目录/深层/更深/文件-✓.txt"), b"deep").unwrap();
    fs::write(root.join("子目录/空文件"), b"").unwrap();

    let enc = encrypt(&root, "密码123".as_bytes()).unwrap();
    assert_eq!(enc, dir.join("文档资料.tuck"));
    assert!(root.exists());
    fs::remove_dir_all(&root).unwrap();

    let out = decrypt(&enc, "密码123".as_bytes()).unwrap();
    assert_eq!(out, root);
    assert_eq!(
        fs::read(out.join("说明.txt")).unwrap(),
        "你好世界".as_bytes()
    );
    assert_eq!(
        fs::read(out.join("子目录/数据.bin")).unwrap(),
        patterned(70_000, 9)
    );
    assert_eq!(
        fs::read(out.join("子目录/深层/更深/文件-✓.txt")).unwrap(),
        b"deep"
    );
    assert!(out.join("空文件夹").is_dir());
    assert_eq!(fs::read(out.join("子目录/空文件")).unwrap(), b"");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_folder_roundtrip() {
    let dir = tmpdir("empty-folder");
    let root = dir.join("nothing");
    fs::create_dir_all(&root).unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    fs::remove_dir_all(&root).unwrap();
    let out = decrypt(&enc, b"pw").unwrap();
    assert!(out.is_dir());
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deeply_nested_folder() {
    let dir = tmpdir("deep");
    let root = dir.join("root");
    let mut deep = root.clone();
    for i in 0..25 {
        deep = deep.join(format!("level{i}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("bottom.txt"), b"bottom").unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    fs::remove_dir_all(&root).unwrap();
    let out = decrypt(&enc, b"pw").unwrap();
    assert_eq!(fs::read(out.join("level0/level1/level2/level3/level4/level5/level6/level7/level8/level9/level10/level11/level12/level13/level14/level15/level16/level17/level18/level19/level20/level21/level22/level23/level24/bottom.txt")).unwrap(), b"bottom");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_password_rejected_no_partial_output() {
    let dir = tmpdir("wrong-pw");
    let src = dir.join("a.txt");
    fs::write(&src, b"hello").unwrap();
    let enc = encrypt(&src, b"correct").unwrap();
    fs::remove_file(&src).unwrap();
    let err = decrypt(&enc, b"WRONG").unwrap_err();
    assert!(matches!(err, Error::AuthFailed), "got {err:?}");
    assert!(!dir.join("a.txt").exists());
    assert!(
        leftovers(&dir).is_empty(),
        "leftovers: {:?}",
        leftovers(&dir)
    );
    // inspect also rejects wrong password
    assert!(matches!(
        inspect_tuck(&enc, b"WRONG").unwrap_err(),
        Error::AuthFailed
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tampered_ciphertext_rejected_no_partial() {
    let dir = tmpdir("tamper");
    let src = dir.join("a.bin");
    fs::write(&src, patterned(80_000, 3)).unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    let mut bytes = fs::read(&enc).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&enc, &bytes).unwrap();
    let err = decrypt(&enc, b"pw").unwrap_err();
    assert!(
        matches!(
            err,
            Error::AuthFailed | Error::InvalidFormat(_) | Error::Truncated(_)
        ),
        "got {err:?}"
    );
    assert!(!dir.join("a.bin").exists());
    assert!(leftovers(&dir).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tampered_header_rejected() {
    let dir = tmpdir("tamper-header");
    let src = dir.join("a.txt");
    fs::write(&src, b"data").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    let mut bytes = fs::read(&enc).unwrap();
    bytes[21] ^= 0x01; // salt byte -> wrong key -> auth failure
    fs::write(&enc, &bytes).unwrap();
    assert!(decrypt(&enc, b"pw").is_err());
    assert!(!dir.join("a.txt").exists());
    assert!(leftovers(&dir).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn truncated_and_appended_rejected_no_partial() {
    let dir = tmpdir("truncate");
    let src = dir.join("a.bin");
    fs::write(&src, patterned(150_000, 5)).unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    let good = fs::read(&enc).unwrap();

    // truncation mid-stream
    fs::write(&enc, &good[..good.len() / 2]).unwrap();
    assert!(decrypt(&enc, b"pw").is_err(), "truncated must fail");
    assert!(!dir.join("a.bin").exists());
    assert!(leftovers(&dir).is_empty());

    // truncation exactly removing final chunk(s) region: keep only header
    fs::write(&enc, &good[..60]).unwrap();
    assert!(decrypt(&enc, b"pw").is_err());
    assert!(!dir.join("a.bin").exists());

    // appended garbage after final chunk
    let mut appended = good.clone();
    appended.extend_from_slice(b"GARBAGEGARBAGE");
    fs::write(&enc, &appended).unwrap();
    assert!(decrypt(&enc, b"pw").is_err(), "appended must fail");
    assert!(!dir.join("a.bin").exists());
    assert!(leftovers(&dir).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn folder_tamper_no_partial_dir() {
    let dir = tmpdir("folder-tamper");
    let root = dir.join("docs");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/f.txt"), patterned(90_000, 11)).unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    fs::remove_dir_all(&root).unwrap();
    let mut bytes = fs::read(&enc).unwrap();
    let last = bytes.len() - 20;
    bytes[last] ^= 0xFF;
    fs::write(&enc, &bytes).unwrap();
    assert!(decrypt(&enc, b"pw").is_err());
    assert!(!root.exists(), "partial folder must not remain");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn target_exists_conflict_and_overwrite() {
    let dir = tmpdir("exists");
    let src = dir.join("a.txt");
    fs::write(&src, b"v1").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    // encrypt again without overwrite -> conflict, original .tuck untouched
    let before = fs::read(&enc).unwrap();
    let err = encrypt(&src, b"pw").unwrap_err();
    assert!(matches!(err, Error::TargetExists(_)), "got {err:?}");
    assert_eq!(fs::read(&enc).unwrap(), before);
    // decrypt while original exists -> conflict
    assert!(matches!(
        decrypt(&enc, b"pw").unwrap_err(),
        Error::TargetExists(_)
    ));
    // overwrite decrypt succeeds
    let out = decrypt_path(&enc, b"pw", true, &AtomicBool::new(false), |_| {}).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"v1");
    // overwrite encrypt succeeds
    fs::write(&src, b"v2").unwrap();
    let enc2 = encrypt_path(
        &src,
        b"pw",
        true,
        TEST_PARAMS,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read(&enc2).unwrap().len(), before.len());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cancellation_cleans_up_encrypt_and_decrypt() {
    let dir = tmpdir("cancel");
    let src = dir.join("big.bin");
    fs::write(&src, patterned(400_000, 13)).unwrap();

    // encrypt cancel: flag set from first progress callback
    let cancel = AtomicBool::new(false);
    let mut calls = 0;
    let err = encrypt_path(&src, b"pw", false, TEST_PARAMS, &cancel, |_| {
        calls += 1;
        if calls >= 1 {
            cancel.store(true, Ordering::Relaxed);
        }
    })
    .unwrap_err();
    // copy loop checks cancel before each read; with 400KB and 64K chunks the
    // callback fires per 8K read, so first callback triggers cancel quickly.
    assert!(matches!(err, Error::Cancelled), "got {err:?}");
    assert!(!dir.join("big.bin.tuck").exists());
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    assert_eq!(fs::read(&src).unwrap().len(), 400_000);

    // decrypt cancel
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    let cancel2 = AtomicBool::new(false);
    let mut calls2 = 0;
    let err2 = decrypt_path(&enc, b"pw", false, &cancel2, |_| {
        calls2 += 1;
        if calls2 >= 1 {
            cancel2.store(true, Ordering::Relaxed);
        }
    })
    .unwrap_err();
    assert!(matches!(err2, Error::Cancelled), "got {err2:?}");
    assert!(!dir.join("big.bin").exists());
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn folder_cancellation_no_partial_dir() {
    let dir = tmpdir("folder-cancel");
    let root = dir.join("many");
    fs::create_dir_all(&root).unwrap();
    for i in 0..8 {
        fs::write(root.join(format!("f{i}.bin")), patterned(50_000, i + 1)).unwrap();
    }
    let cancel = AtomicBool::new(false);
    let mut calls = 0;
    let err = encrypt_path(&root, b"pw", false, TEST_PARAMS, &cancel, |_| {
        calls += 1;
        if calls >= 2 {
            cancel.store(true, Ordering::Relaxed);
        }
    })
    .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "got {err:?}");
    assert!(!dir.join("many.tuck").exists());
    assert!(leftovers(&dir).is_empty());

    let enc = encrypt(&root, b"pw").unwrap();
    fs::remove_dir_all(&root).unwrap();
    let cancel2 = AtomicBool::new(false);
    let mut calls2 = 0;
    let err2 = decrypt_path(&enc, b"pw", false, &cancel2, |_| {
        calls2 += 1;
        if calls2 >= 1 {
            cancel2.store(true, Ordering::Relaxed);
        }
    })
    .unwrap_err();
    assert!(matches!(err2, Error::Cancelled), "got {err2:?}");
    assert!(!root.exists());
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn renamed_tuck_restores_original_name() {
    let dir = tmpdir("renamed");
    let sub = dir.join("elsewhere");
    fs::create_dir_all(&sub).unwrap();
    let src = dir.join("报告.pdf");
    fs::write(&src, b"pdfbytes").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    let renamed = sub.join("随便起的名字.tuck");
    fs::rename(&enc, &renamed).unwrap();
    let out = decrypt(&renamed, b"pw").unwrap();
    assert_eq!(out, sub.join("报告.pdf"));
    assert_eq!(fs::read(&out).unwrap(), b"pdfbytes");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_password_rejected() {
    let dir = tmpdir("empty-pw");
    let src = dir.join("a.txt");
    fs::write(&src, b"x").unwrap();
    assert!(matches!(
        encrypt(&src, b"").unwrap_err(),
        Error::EmptyPassword
    ));
    assert!(!dir.join("a.txt.tuck").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rename_policy_file_multiple_collisions_and_untouched_existing() {
    let dir = tmpdir("rename-file");
    let src = dir.join("report.pdf");
    fs::write(&src, b"v1").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    // existing decrypted target, plus (1)
    fs::write(dir.join("report.pdf"), b"keep-me").unwrap();
    fs::write(dir.join("report (1).pdf"), b"keep-1").unwrap();
    let out = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Rename,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out, dir.join("report (2).pdf"));
    assert_eq!(fs::read(dir.join("report.pdf")).unwrap(), b"keep-me");
    assert_eq!(fs::read(dir.join("report (1).pdf")).unwrap(), b"keep-1");
    assert_eq!(fs::read(&out).unwrap(), b"v1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rename_policy_extensionless_unicode_and_multidot() {
    assert_eq!(
        next_free_path(Path::new("README")).file_name().unwrap(),
        "README"
    );
    let dir = tmpdir("rename-names");
    // extensionless
    let src = dir.join("README");
    fs::write(&src, b"data").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::write(dir.join("README"), b"existing").unwrap();
    let out = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Rename,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out, dir.join("README (1)"));
    // unicode / Chinese
    let src2 = dir.join("报告.pdf");
    fs::write(&src2, b"pdf").unwrap();
    let enc2 = encrypt(&src2, b"pw").unwrap();
    fs::write(dir.join("报告.pdf"), b"old").unwrap();
    let out2 = decrypt_path_with_policy(
        &enc2,
        b"pw",
        ConflictPolicy::Rename,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out2, dir.join("报告 (1).pdf"));
    assert_eq!(fs::read(dir.join("报告.pdf")).unwrap(), b"old");
    // multi-dot: only last extension split
    let src3 = dir.join("archive.tar.gz");
    fs::write(&src3, b"gz").unwrap();
    let enc3 = encrypt(&src3, b"pw").unwrap();
    fs::write(dir.join("archive.tar.gz"), b"oldgz").unwrap();
    let out3 = decrypt_path_with_policy(
        &enc3,
        b"pw",
        ConflictPolicy::Rename,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out3, dir.join("archive.tar (1).gz"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rename_policy_folder_and_encrypt_target() {
    let dir = tmpdir("rename-folder");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.txt"), b"inside").unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    // existing folder named docs with a sentinel file
    fs::write(root.join("sentinel.txt"), b"keep").unwrap();
    let out = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Rename,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out, dir.join("docs (1)"));
    assert_eq!(fs::read(root.join("sentinel.txt")).unwrap(), b"keep");
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"inside");
    // encrypt rename: docs.tuck exists -> docs (1).tuck
    let enc2 = encrypt_path_with_policy(
        &root,
        b"pw",
        ConflictPolicy::Rename,
        TEST_PARAMS,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(enc2, dir.join("docs (1).tuck"));
    assert!(enc.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fail_policy_leaves_existing_untouched_and_overwrite_replaces() {
    let dir = tmpdir("policy-fail-overwrite");
    let src = dir.join("a.txt");
    fs::write(&src, b"v1").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::write(&src, b"existing-bytes").unwrap();
    let err = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Fail,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, Error::TargetExists(_)));
    assert_eq!(fs::read(&src).unwrap(), b"existing-bytes");
    let out = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Overwrite,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out, dir.join("a.txt"));
    assert_eq!(fs::read(&out).unwrap(), b"v1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn folder_encrypt_detects_growth_of_later_file_preserves_existing() {
    let dir = tmpdir("grow-folder");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.txt"), patterned(9000, 21)).unwrap();
    fs::write(root.join("b.txt"), b"orig-b").unwrap();
    let sentinel = dir.join("docs.tuck");
    fs::write(&sentinel, b"sentinel").unwrap();
    let changed = std::cell::Cell::new(false);
    let bpath = root.join("b.txt");
    let err = encrypt_path_with_policy(
        &root,
        b"pw",
        ConflictPolicy::Overwrite,
        TEST_PARAMS,
        &AtomicBool::new(false),
        |_| {
            if !changed.get() {
                changed.set(true);
                fs::write(&bpath, b"orig-b-APPENDED").unwrap();
            }
        },
    )
    .unwrap_err();
    assert!(changed.get());
    assert!(
        matches!(err, Error::SourceChanged(_) | Error::InvalidFormat(_)),
        "got {err:?}"
    );
    assert_eq!(
        fs::read(&sentinel).unwrap(),
        b"sentinel",
        "existing target clobbered"
    );
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn folder_encrypt_detects_shrinkage_of_later_file_preserves_existing() {
    let dir = tmpdir("shrink-folder");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.txt"), patterned(9000, 22)).unwrap();
    fs::write(root.join("b.txt"), patterned(9000, 23)).unwrap();
    let sentinel = dir.join("docs.tuck");
    fs::write(&sentinel, b"sentinel").unwrap();
    let changed = std::cell::Cell::new(false);
    let bpath = root.join("b.txt");
    let err = encrypt_path_with_policy(
        &root,
        b"pw",
        ConflictPolicy::Overwrite,
        TEST_PARAMS,
        &AtomicBool::new(false),
        |_| {
            if !changed.get() {
                changed.set(true);
                fs::write(&bpath, b"x").unwrap();
            }
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, Error::SourceChanged(_) | Error::InvalidFormat(_)),
        "got {err:?}"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"sentinel");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn single_file_encrypt_detects_growth_preserves_existing() {
    let dir = tmpdir("grow-file");
    let src = dir.join("a.bin");
    fs::write(&src, patterned(9000, 24)).unwrap();
    let sentinel = dir.join("a.bin.tuck");
    fs::write(&sentinel, b"sentinel").unwrap();
    let changed = std::cell::Cell::new(false);
    let src2 = src.clone();
    let err = encrypt_path_with_policy(
        &src,
        b"pw",
        ConflictPolicy::Overwrite,
        TEST_PARAMS,
        &AtomicBool::new(false),
        |_| {
            if !changed.get() {
                changed.set(true);
                fs::write(&src2, patterned(12000, 25)).unwrap();
            }
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, Error::SourceChanged(_) | Error::InvalidFormat(_)),
        "got {err:?}"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"sentinel");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overwrite_file_onto_existing_directory_refuses_preserves_dir() {
    let dir = tmpdir("overwrite-file-onto-dir");
    let src = dir.join("a.txt");
    fs::write(&src, b"v1").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    fs::create_dir(&src).unwrap();
    fs::write(src.join("sentinel.txt"), b"keep").unwrap();
    let err = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Overwrite,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            Error::TargetExists(_) | Error::InvalidPath(_) | Error::InvalidFormat(_)
        ),
        "got {err:?}"
    );
    assert_eq!(fs::read(src.join("sentinel.txt")).unwrap(), b"keep");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overwrite_folder_onto_existing_file_refuses_preserves_file() {
    let dir = tmpdir("overwrite-folder-onto-file");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("f.txt"), b"inside").unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    fs::remove_dir_all(&root).unwrap();
    fs::write(&root, b"keep-file").unwrap();
    let err = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Overwrite,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            Error::TargetExists(_) | Error::InvalidPath(_) | Error::InvalidFormat(_)
        ),
        "got {err:?}"
    );
    assert_eq!(fs::read(&root).unwrap(), b"keep-file");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn encrypt_overwrite_onto_existing_directory_refuses_preserves_dir() {
    let dir = tmpdir("encrypt-onto-dir");
    let src = dir.join("a.txt");
    fs::write(&src, b"v1").unwrap();
    let target = dir.join("a.txt.tuck");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("sentinel.txt"), b"keep").unwrap();
    let err = encrypt_path_with_policy(
        &src,
        b"pw",
        ConflictPolicy::Overwrite,
        TEST_PARAMS,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            Error::TargetExists(_) | Error::InvalidPath(_) | Error::InvalidFormat(_)
        ),
        "got {err:?}"
    );
    assert_eq!(fs::read(target.join("sentinel.txt")).unwrap(), b"keep");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overwrite_folder_replaces_same_type_folder() {
    let dir = tmpdir("overwrite-folder-ok");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("new.txt"), b"new-content").unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    fs::write(root.join("old.txt"), b"old").unwrap();
    fs::remove_file(root.join("new.txt")).unwrap();
    let out = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Overwrite,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(out, root);
    assert_eq!(fs::read(root.join("new.txt")).unwrap(), b"new-content");
    assert!(!root.join("old.txt").exists());
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fail_and_rename_do_not_clobber_target_appearing_mid_operation() {
    let dir = tmpdir("race-target");
    let src = dir.join("a.txt");
    fs::write(&src, patterned(20000, 31)).unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::remove_file(&src).unwrap();
    // Fail: target appears during decrypt (first progress) -> preserved, error.
    let appeared = std::cell::Cell::new(false);
    let target = src.clone();
    let target2 = target.clone();
    let err = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Fail,
        &AtomicBool::new(false),
        |_| {
            if !appeared.get() {
                appeared.set(true);
                fs::write(&target2, b"concurrent").unwrap();
            }
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::TargetExists(_)), "got {err:?}");
    assert_eq!(fs::read(&target).unwrap(), b"concurrent");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    // Rename: target appears during decrypt -> writes (1), concurrent preserved.
    let appeared2 = std::cell::Cell::new(false);
    let target3 = target.clone();
    let out = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Rename,
        &AtomicBool::new(false),
        |_| {
            if !appeared2.get() {
                appeared2.set(true);
                // target (a.txt) already exists from the Fail case; nothing new needed
                let _ = &target3;
            }
        },
    )
    .unwrap();
    assert_eq!(out, dir.join("a (1).txt"));
    assert_eq!(fs::read(&target).unwrap(), b"concurrent");
    assert_eq!(fs::read(&out).unwrap(), patterned(20000, 31));
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cancel_before_publication_preserves_existing_target_encrypt() {
    let dir = tmpdir("cancel-before-publish-enc");
    let src = dir.join("empty.bin");
    fs::write(&src, b"").unwrap();
    let sentinel = dir.join("empty.bin.tuck");
    fs::write(&sentinel, b"sentinel").unwrap();
    let cancel = AtomicBool::new(false);
    let err = encrypt_path_with_policy(
        &src,
        b"pw",
        ConflictPolicy::Overwrite,
        TEST_PARAMS,
        &cancel,
        |p| {
            if p.total == 0 {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "got {err:?}");
    assert_eq!(fs::read(&sentinel).unwrap(), b"sentinel");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cancel_before_publication_preserves_existing_target_decrypt() {
    let dir = tmpdir("cancel-before-publish-dec");
    let src = dir.join("a.txt");
    fs::write(&src, b"hello-cancel").unwrap();
    let enc = encrypt(&src, b"pw").unwrap();
    fs::write(&src, b"sentinel").unwrap();
    let cancel = AtomicBool::new(false);
    let err = decrypt_path_with_policy(&enc, b"pw", ConflictPolicy::Overwrite, &cancel, |p| {
        if p.total > 0 && p.done >= p.total {
            cancel.store(true, Ordering::Relaxed);
        }
    })
    .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "got {err:?}");
    assert_eq!(fs::read(&src).unwrap(), b"sentinel");
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn folder_overwrite_backup_cleanup_failure_keeps_published_output() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("backup-cleanup-fails");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("new.txt"), b"complete-new").unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    fs::remove_dir_all(&root).unwrap();
    // Old folder: directories 0,3,6,... with a keep file, files elsewhere,
    // created in numeric order; entry 0 is made read-only so deleting the
    // backup of the replaced folder fails part-way through.
    fs::create_dir(&root).unwrap();
    for i in 0..20 {
        if i % 3 == 0 {
            fs::create_dir(root.join(i.to_string())).unwrap();
            fs::write(root.join(i.to_string()).join("keep"), b"old").unwrap();
        } else {
            fs::write(root.join(i.to_string()), b"old").unwrap();
        }
    }
    let readonly = root.join("0");
    fs::set_permissions(&readonly, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(readonly.join("probe"), b"x").is_ok() {
        // Root ignores mode bits; the failure cannot be simulated.
        let _ = fs::remove_file(readonly.join("probe"));
        let _ = fs::set_permissions(&readonly, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let err = decrypt_path_with_policy(
        &enc,
        b"pw",
        ConflictPolicy::Overwrite,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap_err();
    // Publication is the commit point: the complete new output stays.
    assert_eq!(
        fs::read(root.join("new.txt")).unwrap(),
        b"complete-new",
        "published output was discarded on cleanup failure: {err:?}"
    );
    assert!(!root.join("0").exists(), "partial old folder was restored");
    // The user is told replacement completed and where remnants remain.
    let msg = err.to_string();
    assert!(msg.contains("completed"), "{msg}");
    let backups: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n.contains("tmpbackup"))
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert!(msg.contains(&backups[0]), "{msg}");
    let _ = fs::set_permissions(
        dir.join(&backups[0]).join("0"),
        fs::Permissions::from_mode(0o700),
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_reports_kind_and_target() {
    let dir = tmpdir("inspect");
    let root = dir.join("docs");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("f.txt"), b"hi").unwrap();
    let enc = encrypt(&root, b"pw").unwrap();
    let info = inspect_tuck(&enc, b"pw").unwrap();
    assert_eq!(info.kind, tuck_core::Kind::Folder);
    assert_eq!(info.root_name, "docs");
    assert_eq!(info.target_path, dir.join("docs"));
    let _ = fs::remove_dir_all(&dir);
}
