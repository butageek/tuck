// Tuck desktop GUI. No tray, no daemon: closing the window exits the process.
//
// Startup path arguments (file association / context menu / double-click):
//   Tuck.exe "<path>" ["<path>" ...]
//   -> pre-fills the selected target(s); mode auto-detected in the frontend
//      (.tuck suffix = decrypt). A single-instance lock forwards arguments
//      from additional launches (e.g. Explorer context-menu multi-selection)
//      to the running window.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod update;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tuck_core::{
    decrypt_path_with_policy, encrypt_path_with_policy, inspect_tuck, ConflictPolicy, KdfParams,
};
use zeroize::Zeroizing;

struct AppState {
    /// Paths not yet handed to the frontend (startup arguments and paths
    /// forwarded while the webview is still loading).
    pending_paths: Mutex<Vec<String>>,
    frontend_ready: AtomicBool,
    cancel: Arc<AtomicBool>,
    running: Mutex<bool>,
    updater: update::Updater,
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

/// Drain paths received before the frontend registered its event listener.
/// Called once after the frontend has wired up `listen("tuck-paths", ...)`.
#[tauri::command]
fn frontend_ready(state: State<'_, AppState>) -> Vec<String> {
    let mut pending = state.pending_paths.lock().unwrap();
    state.frontend_ready.store(true, Ordering::SeqCst);
    std::mem::take(&mut *pending)
}

fn parse_paths<I>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut paths = Vec::new();
    for arg in args {
        if arg.trim().is_empty() || arg.starts_with("--") {
            continue;
        }
        if !paths.contains(&arg) {
            paths.push(arg);
        }
    }
    paths
}

/// Add paths from another Tuck launch to the running window. If the frontend
/// is not ready yet they stay queued for `frontend_ready`; otherwise all
/// queued paths are emitted as one `tuck-paths` event.
fn queue_paths(app: &AppHandle, paths: Vec<String>) {
    if paths.is_empty() {
        return;
    }
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let to_emit = {
        let mut pending = state.pending_paths.lock().unwrap();
        for path in paths {
            if !pending.contains(&path) {
                pending.push(path);
            }
        }
        if state.frontend_ready.load(Ordering::SeqCst) {
            std::mem::take(&mut *pending)
        } else {
            Vec::new()
        }
    };
    if !to_emit.is_empty() {
        let _ = app.emit("tuck-paths", to_emit);
    }
}

fn emit_update(app: &AppHandle, view: update::UpdateView) {
    let _ = app.emit("tuck-update", view);
}

/// Start one best-effort background check. The state moves to `Checking`
/// immediately and the outcome arrives as a `tuck-update` event.
fn start_update_check(app: AppHandle) {
    let Some(view) = app
        .try_state::<AppState>()
        .and_then(|state| state.updater.claim_checking())
    else {
        return;
    };
    emit_update(&app, view);
    tauri::async_runtime::spawn_blocking(move || {
        let next = update::check();
        let Some(view) = app
            .try_state::<AppState>()
            .map(|state| state.updater.set(next))
        else {
            return;
        };
        emit_update(&app, view);
    });
}

#[tauri::command]
fn update_state(state: State<'_, AppState>) -> update::UpdateView {
    state.updater.current_view()
}

#[tauri::command]
fn check_for_updates(app: AppHandle) {
    start_update_check(app);
}

/// Start the official installer. It stops this process at its replace step,
/// installs the latest release and relaunches Tuck. If it exits while Tuck is
/// still alive it gave up before replacing anything and the UI says so.
#[tauri::command]
fn install_update(app: AppHandle) -> Result<(), String> {
    let (version, view) = {
        let state = app.state::<AppState>();
        state.updater.claim_installing()?
    };
    emit_update(&app, view);
    match update::spawn_installer(&version) {
        Ok((log_path, mut child)) => {
            tauri::async_runtime::spawn_blocking(move || {
                let status = child.wait();
                eprintln!(
                    "tuck: update installer exited early ({status:?}) — see {}",
                    log_path.display()
                );
                // Still alive: the installer never reached its replace step.
                let Some(view) = app
                    .try_state::<AppState>()
                    .map(|state| state.updater.set(update::State::InstallFailed(version)))
                else {
                    return;
                };
                emit_update(&app, view);
            });
            Ok(())
        }
        Err(reason) => {
            let log = update::update_log_path();
            update::append_update_log(
                &log,
                &format!(
                    "=== Tuck {}: update to v{} did not start — {reason} ===",
                    update::CURRENT,
                    version
                ),
            );
            let view = app
                .state::<AppState>()
                .updater
                .set(update::State::InstallFailed(version));
            emit_update(&app, view);
            Err(reason)
        }
    }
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
    // Non-flag arguments (file association / context menu pass quoted paths).
    let initial_paths = parse_paths(
        std::env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned()),
    );

    tauri::Builder::default()
        .manage(AppState {
            pending_paths: Mutex::new(initial_paths),
            frontend_ready: AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            running: Mutex::new(false),
            updater: update::Updater::default(),
        })
        .setup(|app| {
            if update::CHECK_UPDATES {
                let handle = app.handle().clone();
                let _ = std::thread::Builder::new()
                    .name("tuck-update-check".into())
                    .spawn(move || {
                        std::thread::sleep(update::STARTUP_DELAY);
                        start_update_check(handle);
                    });
            }
            Ok(())
        })
        // Single-instance plugin must be registered before other plugins.
        // Secondary launches (e.g. Explorer launching one process per
        // selected file) forward their path arguments to the first window.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            let paths = parse_paths(args.into_iter().skip(1));
            if paths.is_empty() {
                return;
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
            queue_paths(app, paths);
        }))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            frontend_ready,
            preview_path,
            inspect_tuck_cmd,
            encrypt_path_cmd,
            decrypt_path_cmd,
            cancel_operation,
            update_state,
            check_for_updates,
            install_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running Tuck");
}
