// Tuck desktop GUI. No tray, no daemon: closing the window exits the process.
//
// Startup path argument (file association / context menu / double-click):
//   Tuck.exe "<path>"   -> pre-fills the selected target; mode auto-detected
//                          in the frontend (.tuck suffix = decrypt).

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tuck_core::{
    decrypt_path_with_policy, encrypt_path_with_policy, inspect_tuck, ConflictPolicy, KdfParams,
};
use zeroize::Zeroizing;

struct AppState {
    initial_path: Option<String>,
    cancel: Arc<AtomicBool>,
    running: Mutex<bool>,
}

#[derive(Clone, Serialize)]
struct ProgressPayload {
    done: u64,
    total: u64,
}

#[derive(Clone, Serialize)]
struct Preview {
    mode: String, // "encrypt" | "decrypt"
    target_path: String,
    /// Next free sibling when target exists (for the Create-new button).
    renamed_target_path: String,
    target_exists: bool,
    kind: String, // "file" | "folder" | "unknown"
}

fn err_string<E: std::fmt::Display>(e: E) -> String {
    format!("{e}")
}

fn policy_from_args(
    conflict: Option<String>,
    overwrite: Option<bool>,
) -> Result<ConflictPolicy, String> {
    if let Some(c) = conflict {
        if !c.trim().is_empty() {
            return ConflictPolicy::parse(&c).map_err(err_string);
        }
    }
    Ok(ConflictPolicy::from_overwrite(overwrite.unwrap_or(false)))
}

/// Fast preview for a selected path: mode auto-detection, target guess,
/// whether the (encrypt) target exists. Runs off the UI thread
/// (`spawn_blocking`) and NEVER derives a key: for `.tuck` files the real
/// target lives inside the encrypted payload, so this returns the
/// stripped-suffix guess only. Password-backed inspection is the separate
/// `inspect_tuck_cmd`, invoked solely when the user clicks Decrypt.
#[tauri::command]
async fn preview_path(path: String) -> Result<Preview, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(&path);
        if tuck_core::is_tuck_path(&p) {
            let guess = p.with_extension("");
            let renamed = tuck_core::next_free_path(&guess);
            Ok(Preview {
                mode: "decrypt".into(),
                target_exists: tuck_core::target_exists(&guess),
                target_path: guess.display().to_string(),
                renamed_target_path: renamed.display().to_string(),
                kind: "unknown".into(),
            })
        } else {
            let md = std::fs::metadata(&p).map_err(err_string)?;
            let kind = if md.is_dir() { "folder" } else { "file" };
            let target = tuck_core::encrypt_target_path(&p);
            let renamed = tuck_core::next_free_path(&target);
            Ok(Preview {
                mode: "encrypt".into(),
                target_exists: tuck_core::target_exists(&target),
                target_path: target.display().to_string(),
                renamed_target_path: renamed.display().to_string(),
                kind: kind.into(),
            })
        }
    })
    .await
    .map_err(|_| "operation failed unexpectedly".to_string())?
}

/// Password-backed decrypt inspection: verifies the password (first-chunk
/// AEAD) and reports the real target + its Rename sibling. Only called from
/// the frontend at Decrypt-click time, before any conflict prompt, so a
/// wrong password errors immediately and never reaches the modal.
#[tauri::command]
async fn inspect_tuck_cmd(path: String, password: String) -> Result<Preview, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(&path);
        let info = inspect_tuck(&p, password.as_bytes()).map_err(err_string)?;
        let kind = match info.kind {
            tuck_core::Kind::File => "file",
            tuck_core::Kind::Folder => "folder",
        };
        Ok(Preview {
            mode: "decrypt".into(),
            target_exists: tuck_core::target_exists(&info.target_path),
            target_path: info.target_path.display().to_string(),
            renamed_target_path: info.renamed_target_path.display().to_string(),
            kind: kind.into(),
        })
    })
    .await
    .map_err(|_| "operation failed unexpectedly".to_string())?
}

#[tauri::command]
fn initial_path(state: State<'_, AppState>) -> Option<String> {
    state.initial_path.clone()
}

#[tauri::command]
fn cancel_operation(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::Relaxed);
}

fn begin_operation(state: &AppState) -> Result<(), String> {
    // Reset cancel so a previous Cancel does not poison this operation.
    state.cancel.store(false, Ordering::Relaxed);
    let mut running = state.running.lock().unwrap();
    if *running {
        return Err("an operation is already running".into());
    }
    *running = true;
    Ok(())
}

#[tauri::command]
async fn encrypt_path_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    password: String,
    conflict: Option<String>,
    overwrite: Option<bool>,
) -> Result<String, String> {
    let policy = policy_from_args(conflict, overwrite)?;
    begin_operation(&state)?;
    let password = Zeroizing::new(password);
    let src = PathBuf::from(&path);
    let cancel_flag = state.cancel.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let flag = cancel_flag;
        encrypt_path_with_policy(
            &src,
            password.as_bytes(),
            policy,
            KdfParams::default(),
            &flag,
            |p| {
                let _ = app.emit(
                    "tuck-progress",
                    ProgressPayload {
                        done: p.done,
                        total: p.total,
                    },
                );
            },
        )
    })
    .await;
    *state.running.lock().unwrap() = false;
    match result {
        Ok(Ok(out)) => Ok(out.display().to_string()),
        Ok(Err(e)) => Err(err_string(e)),
        Err(_) => Err("operation failed unexpectedly".into()),
    }
}

#[tauri::command]
async fn decrypt_path_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    password: String,
    conflict: Option<String>,
    overwrite: Option<bool>,
) -> Result<String, String> {
    let policy = policy_from_args(conflict, overwrite)?;
    begin_operation(&state)?;
    let password = Zeroizing::new(password);
    let src = PathBuf::from(&path);
    let cancel_flag = state.cancel.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let flag = cancel_flag;
        decrypt_path_with_policy(&src, password.as_bytes(), policy, &flag, |p| {
            let _ = app.emit(
                "tuck-progress",
                ProgressPayload {
                    done: p.done,
                    total: p.total,
                },
            );
        })
    })
    .await;
    *state.running.lock().unwrap() = false;
    match result {
        Ok(Ok(out)) => Ok(out.display().to_string()),
        Ok(Err(e)) => Err(err_string(e)),
        Err(_) => Err("operation failed unexpectedly".into()),
    }
}

fn main() {
    // First non-flag argument (file association / context menu passes "%1").
    let initial = std::env::args_os()
        .skip(1)
        .find(|a| !a.to_string_lossy().starts_with("--"))
        .map(|a| PathBuf::from(a).display().to_string())
        .filter(|s| !s.trim().is_empty());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            initial_path: initial,
            cancel: Arc::new(AtomicBool::new(false)),
            running: Mutex::new(false),
        })
        .invoke_handler(tauri::generate_handler![
            initial_path,
            preview_path,
            inspect_tuck_cmd,
            encrypt_path_cmd,
            decrypt_path_cmd,
            cancel_operation
        ])
        .run(tauri::generate_context!())
        .expect("error while running Tuck");
}
