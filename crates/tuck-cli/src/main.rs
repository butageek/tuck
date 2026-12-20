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

struct Cli {
    decrypt: bool,
    path: PathBuf,
    policy: ConflictPolicy,
    password: Option<String>,
    password_env: Option<String>,
}

/// Sequential parse: an option value is consumed exactly once, so e.g.
/// `--password --overwrite` sets the password to "--overwrite" and does NOT
/// also set the overwrite flag.
fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mode = args.first().map(|s| s.as_str()).ok_or("missing mode")?;
    let decrypt = match mode {
        "encrypt" => false,
        "decrypt" => true,
        other => return Err(format!("unknown mode {other:?} (expected encrypt|decrypt)")),
    };
    let mut path: Option<PathBuf> = None;
    let mut overwrite = false;
    let mut rename = false;
    let mut password: Option<String> = None;
    let mut password_env: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if let Some(value) = arg.strip_prefix("--password=") {
            if password.is_some() {
                return Err("duplicate --password".into());
            }
            password = Some(value.to_string());
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--password-env=") {
            if password_env.is_some() {
                return Err("duplicate --password-env".into());
            }
            password_env = Some(value.to_string());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--password" | "--password-env" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?
                    .clone();
                let slot = if arg == "--password" {
                    &mut password
                } else {
                    &mut password_env
                };
                if slot.is_some() {
                    return Err(format!("duplicate {arg}"));
                }
                *slot = Some(value);
                i += 2;
            }
            "--overwrite" => {
                overwrite = true;
                i += 1;
            }
            "--rename" => {
                rename = true;
                i += 1;
            }
            _ if arg.starts_with("--") => return Err(format!("unknown option {arg:?}")),
            _ => {
                if path.is_some() {
                    return Err(format!("unexpected extra argument {arg:?}"));
                }
                path = Some(PathBuf::from(arg));
                i += 1;
            }
        }
    }
    if overwrite && rename {
        return Err("--overwrite and --rename are mutually exclusive".into());
    }
    let policy = if overwrite {
        ConflictPolicy::Overwrite
    } else if rename {
        ConflictPolicy::Rename
    } else {
        ConflictPolicy::Fail
    };
    Ok(Cli {
        decrypt,
        path: path.ok_or("missing path")?,
        policy,
        password,
        password_env,
    })
}

fn read_password(cli: &Cli) -> Zeroizing<String> {
    if let Some(v) = &cli.password {
        return Zeroizing::new(v.clone());
    }
    let env_name = cli.password_env.as_deref().unwrap_or("TUCK_PASSWORD");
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
    let cli = match parse_args(&args) {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!("error: {e}");
            // Missing-mode/path keeps the historic usage+exit-2 shape.
            if e == "missing mode" || e == "missing path" {
                usage();
            }
            return ExitCode::from(2);
        }
    };
    let path = &cli.path;
    let password = read_password(&cli);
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

    let result = if !cli.decrypt {
        if is_tuck_path(path) {
            eprintln!("refusing to encrypt a .tuck file: {}", path.display());
            return ExitCode::from(2);
        }
        encrypt_path_with_policy(
            path,
            password.as_bytes(),
            cli.policy,
            KdfParams::default(),
            &cancel,
            progress,
        )
    } else {
        if !is_tuck_path(path) {
            eprintln!("decrypt expects a .tuck file: {}", path.display());
            return ExitCode::from(2);
        }
        decrypt_path_with_policy(path, password.as_bytes(), cli.policy, &cancel, progress)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, String> {
        parse_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn option_value_is_consumed_exactly_once_never_rescanned_as_flag() {
        // The reported bug: this used to also set Overwrite.
        let cli = parse(&["encrypt", "a", "--password", "--overwrite"]).unwrap();
        assert_eq!(cli.policy, ConflictPolicy::Fail);
        assert_eq!(cli.password.as_deref(), Some("--overwrite"));
        assert_eq!(cli.path, PathBuf::from("a"));

        let cli = parse(&["encrypt", "a", "--password-env", "--rename"]).unwrap();
        assert_eq!(cli.policy, ConflictPolicy::Fail);
        assert_eq!(cli.password_env.as_deref(), Some("--rename"));

        let cli = parse(&[
            "decrypt",
            "a.tuck",
            "--password",
            "--overwrite",
            "--overwrite",
        ])
        .unwrap();
        assert!(cli.decrypt);
        assert_eq!(cli.policy, ConflictPolicy::Overwrite);
        assert_eq!(cli.password.as_deref(), Some("--overwrite"));

        // Flags may precede the path; a value may look like a flag anywhere.
        let cli = parse(&["encrypt", "--password", "--rename", "a", "--rename"]).unwrap();
        assert_eq!(cli.policy, ConflictPolicy::Rename);
        assert_eq!(cli.password.as_deref(), Some("--rename"));
        assert_eq!(cli.path, PathBuf::from("a"));
    }

    #[test]
    fn malformed_invocations_are_errors() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["frob", "a"]).is_err());
        assert!(parse(&["encrypt"]).is_err());
        assert!(parse(&["encrypt", "a", "b"]).is_err());
        assert!(parse(&["encrypt", "a", "--password"]).is_err());
        assert!(parse(&["encrypt", "a", "--password-env"]).is_err());
        assert!(parse(&["encrypt", "a", "--bogus"]).is_err());
        assert!(parse(&["encrypt", "a", "--password", "x", "--password", "y"]).is_err());
        assert!(parse(&["encrypt", "a", "--overwrite", "--rename"]).is_err());
    }

    #[test]
    fn equals_form_consumes_value_in_same_token() {
        let cli = parse(&["encrypt", "a", "--password=--overwrite"]).unwrap();
        assert_eq!(cli.policy, ConflictPolicy::Fail);
        assert_eq!(cli.password.as_deref(), Some("--overwrite"));
        let cli = parse(&["encrypt", "a", "--password-env=MY_VAR", "--rename"]).unwrap();
        assert_eq!(cli.policy, ConflictPolicy::Rename);
        assert_eq!(cli.password_env.as_deref(), Some("MY_VAR"));
    }

    #[test]
    fn defaults_are_fail_policy() {
        let cli = parse(&["encrypt", "a"]).unwrap();
        assert_eq!(cli.policy, ConflictPolicy::Fail);
        assert!(!cli.decrypt);
    }
}
