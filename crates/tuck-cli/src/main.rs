//! Minimal CLI harness over tuck-core (also used for Windows smoke tests).
//!
//! Usage:
//!   tuck encrypt <path> [--overwrite|--rename] [--password-env VAR] [--password PW]
//!   tuck decrypt <path.tuck> [--overwrite|--rename] [--password-env VAR] [--password PW]
//!
//! Conflict policy: default Fail (`TargetExists` error, existing file
//! untouched); `--overwrite` replaces; `--rename` writes the next free
//! sibling (`name (1).ext`).
//!
//! Password resolution: --password > env var named by --password-env
//! (default TUCK_PASSWORD) > one line read from stdin (prompt on stderr).
//! The GUI never uses this binary; it links tuck-core directly.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use tuck_core::{
    decrypt_path_with_policy, encrypt_path_with_policy, is_tuck_path, ConflictPolicy, KdfParams,
};
use zeroize::Zeroizing;

fn usage() -> ! {
    eprintln!("usage:\n  tuck encrypt <path> [--overwrite|--rename] [--password-env VAR] [--password PW]\n  tuck decrypt <path.tuck> [--overwrite|--rename] [--password-env VAR] [--password PW]");
    std::process::exit(2);
}

fn read_password(args: &[String]) -> Zeroizing<String> {
    if let Some(i) = args.iter().position(|a| a == "--password") {
        let v = args.get(i + 1).unwrap_or_else(|| usage());
        return Zeroizing::new(v.clone());
    }
    let env_name = args
        .iter()
        .position(|a| a == "--password-env")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str())
        .unwrap_or("TUCK_PASSWORD");
    if let Ok(v) = std::env::var(env_name) {
        return Zeroizing::new(v);
    }
    eprint!("Password: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or_else(|| usage());
    if mode != "encrypt" && mode != "decrypt" {
        usage();
    }
    let rest = &args[1..];
    let path_str = rest
        .iter()
        .find(|a| {
            !a.starts_with("--") && {
                // value of --password / --password-env is not the path
                !rest
                    .windows(2)
                    .any(|w| (w[0] == "--password" || w[0] == "--password-env") && w[1] == **a)
            }
        })
        .unwrap_or_else(|| usage());
    let overwrite = rest.iter().any(|a| a == "--overwrite");
    let rename = rest.iter().any(|a| a == "--rename");
    if overwrite && rename {
        eprintln!("error: --overwrite and --rename are mutually exclusive");
        return ExitCode::from(2);
    }
    let policy = if overwrite {
        ConflictPolicy::Overwrite
    } else if rename {
        ConflictPolicy::Rename
    } else {
        ConflictPolicy::Fail
    };
    let path = PathBuf::from(path_str);
    let password = read_password(rest);
    let cancel = AtomicBool::new(false);
    let mut last_pct = -1i64;
    let progress = |p: tuck_core::Progress| {
        if let Some(pct) = p.done.checked_mul(100).and_then(|d| d.checked_div(p.total)) {
            let pct = pct as i64;
            if pct != last_pct {
                last_pct = pct;
                eprintln!("progress: {pct}%");
            }
        }
    };

    let result = if mode == "encrypt" {
        if is_tuck_path(&path) {
            eprintln!("refusing to encrypt a .tuck file: {}", path.display());
            return ExitCode::from(2);
        }
        encrypt_path_with_policy(
            &path,
            password.as_bytes(),
            policy,
            KdfParams::default(),
            &cancel,
            progress,
        )
    } else {
        if !is_tuck_path(&path) {
            eprintln!("decrypt expects a .tuck file: {}", path.display());
            return ExitCode::from(2);
        }
        decrypt_path_with_policy(&path, password.as_bytes(), policy, &cancel, progress)
    };

    match result {
        Ok(out) => {
            println!("{}", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
