//! In-app update check and in-place upgrade against GitHub Releases.
//!
//! Follows the same pattern as the author's other recent Windows apps
//! (pound, taskbud, maxtokens, linkport): one best-effort `releases/latest`
//! lookup compared with `CARGO_PKG_VERSION`, and applying an update reuses
//! the official `tools/install.ps1` (which stops this process, verifies the
//! release checksum, installs in place and relaunches Tuck).
//!
//! Checking never blocks startup and never installs anything without a
//! click. A failed check degrades to "no update known"; a failed install
//! keeps the running version and points at `update.log`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

/// The running version (`[workspace.package] version`).
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
/// Check for a newer release after startup (the footer can check again).
pub const CHECK_UPDATES: bool = true;
/// Let the window settle before the first background check.
pub const STARTUP_DELAY: Duration = Duration::from_secs(3);

const LATEST_PATH: &str = "/repos/butageek/tuck/releases/latest";
const INSTALLER_URL: &str =
    "https://raw.githubusercontent.com/butageek/tuck/main/tools/install.ps1";
const INSTALL_DIR: &str = "Tuck";

#[cfg(windows)]
const MAX_RELEASE_BODY: usize = 1 << 20;

/// Where the updater stands. One check and one install at a time; every
/// terminal state can be reached again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum State {
    /// No check has run yet (or checks are off).
    #[default]
    Unknown,
    Checking,
    /// The newest release is the running version (or older: a dev build).
    UpToDate,
    /// A newer release exists: its version, `v` stripped.
    Available(String),
    /// The check failed: why (offline, rate-limited, a bad tag).
    Failed(String),
    /// The installer is running; this process expects to be stopped by it.
    Installing(String),
    /// The installer exited while this process is still alive: it gave up
    /// before the replace step (download failed, …).
    InstallFailed(String),
}

impl State {
    /// The version waiting to be installed, if any.
    fn pending(&self) -> Option<&str> {
        match self {
            State::Available(v) | State::Installing(v) | State::InstallFailed(v) => Some(v),
            _ => None,
        }
    }
}

/// The updater's state, shared between Tauri commands and background threads.
#[derive(Debug, Default)]
pub struct Updater {
    state: Mutex<State>,
}

impl Updater {
    #[cfg(test)]
    pub fn state(&self) -> State {
        self.state.lock().unwrap().clone()
    }

    pub fn is_installing(&self) -> bool {
        matches!(*self.state.lock().unwrap(), State::Installing(_))
    }

    pub fn current_view(&self) -> UpdateView {
        view(&self.state.lock().unwrap())
    }

    pub fn set(&self, state: State) -> UpdateView {
        let mut guard = self.state.lock().unwrap();
        *guard = state;
        view(&guard)
    }

    /// Atomically move to `Checking`, unless a check or install is already
    /// running. Returns the view to announce when it did.
    pub fn claim_checking(&self) -> Option<UpdateView> {
        let mut guard = self.state.lock().unwrap();
        if matches!(*guard, State::Checking | State::Installing(_)) {
            return None;
        }
        *guard = State::Checking;
        Some(view(&guard))
    }

    /// Atomically move to `Installing` for the pending version, if any.
    pub fn claim_installing(&self) -> Result<(String, UpdateView), String> {
        let mut guard = self.state.lock().unwrap();
        if matches!(*guard, State::Installing(_)) {
            return Err("an update is already being installed".into());
        }
        let version = match &*guard {
            State::Available(v) | State::InstallFailed(v) => v.clone(),
            _ => return Err("no update is available".into()),
        };
        *guard = State::Installing(version.clone());
        let view = view(&guard);
        Ok((version, view))
    }
}

// ------------------------------------------------------------- checking ----

/// Ask GitHub for the newest published release and classify it against
/// `CURRENT`. Never fails: a problem becomes `State::Failed` with a reason.
pub fn check() -> State {
    match latest_release_tag() {
        Ok(tag) => classify(&tag, CURRENT),
        Err(e) => State::Failed(e),
    }
}

/// `tag_name` of a `releases/latest` document: `v0.1.1`.
fn latest_tag(body: &str) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("unexpected response: {e}"))?;
    value
        .get("tag_name")
        .and_then(|t| t.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "no tag_name in the release document".to_string())
}

/// What a release tag means for the running version.
fn classify(latest_tag: &str, current: &str) -> State {
    let latest = strip_v(latest_tag).to_string();
    match parse_version(&latest) {
        Some(_) if is_newer(&latest, current) => State::Available(latest),
        Some(_) => State::UpToDate,
        None => State::Failed(format!("tag {latest_tag:?} is not a version")),
    }
}

fn strip_v(version: &str) -> &str {
    version.trim().trim_start_matches(['v', 'V'])
}

/// `1.2.3` → `(1, 2, 3)`. Exactly three numeric parts; garbage, a missing
/// part or a prerelease suffix is `None`, so a bad tag can never be offered.
fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let numbers: Vec<&str> = version.trim().split('.').collect();
    if numbers.len() != 3 {
        return None;
    }
    Some((
        numbers[0].parse().ok()?,
        numbers[1].parse().ok()?,
        numbers[2].parse().ok()?,
    ))
}

/// Numeric `major.minor.patch` comparison; a `v` prefix on either side is
/// ignored, and anything unparseable is "not newer".
fn is_newer(latest: &str, current: &str) -> bool {
    match (
        parse_version(strip_v(latest)),
        parse_version(strip_v(current)),
    ) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

#[cfg(windows)]
fn latest_release_tag() -> Result<String, String> {
    let headers = format!("User-Agent: tuck/{CURRENT}\r\nAccept: application/vnd.github+json\r\n");
    let body = native_http::https_get("api.github.com", LATEST_PATH, &headers, MAX_RELEASE_BODY)
        .ok_or_else(|| "cannot reach GitHub".to_string())?;
    let body = String::from_utf8(body).map_err(|_| "unexpected response".to_string())?;
    latest_tag(&body)
}

#[cfg(not(windows))]
fn latest_release_tag() -> Result<String, String> {
    Err("in-app updates are available on Windows".into())
}

/// Minimal HTTPS GET on WinHTTP (`winhttp.dll`, a Windows system DLL), like
/// pound's updater: no extra HTTP crate, no PowerShell spawn for the check.
/// The response is bounded by `max_body`.
#[cfg(windows)]
mod native_http {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE,
    };

    /// Own an HINTERNET and close it on every return path.
    struct Handle(*mut c_void);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: opened by WinHTTP below, closed exactly once.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn https_get(host: &str, path: &str, headers: &str, max_body: usize) -> Option<Vec<u8>> {
        const TIMEOUT_MS: i32 = 10_000;

        let agent = wide("tuck");
        // SAFETY: every pointer stays alive through its call (WinHTTP copies
        // the strings it needs) and returned handles are wrapped in Handle
        // for unconditional cleanup.
        let session = Handle(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        });
        if session.0.is_null() {
            return None;
        }
        unsafe {
            WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS);
        }

        let host = wide(host);
        let connection = Handle(unsafe { WinHttpConnect(session.0, host.as_ptr(), 443, 0) });
        if connection.0.is_null() {
            return None;
        }

        let verb = wide("GET");
        let object = wide(path);
        let request = Handle(unsafe {
            WinHttpOpenRequest(
                connection.0,
                verb.as_ptr(),
                object.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        });
        if request.0.is_null() {
            return None;
        }

        let headers = wide(headers);
        // u32::MAX (the Win32 (DWORD)-1 convention): the header block is
        // NUL-terminated, so WinHTTP measures it itself.
        let sent = unsafe {
            WinHttpSendRequest(request.0, headers.as_ptr(), u32::MAX, ptr::null(), 0, 0, 0)
        };
        if sent == 0 || unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) } == 0 {
            return None;
        }

        let mut status = 0u32;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        let status_ok = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                std::ptr::addr_of_mut!(status).cast(),
                &mut status_len,
                ptr::null_mut(),
            )
        };
        if status_ok == 0 || status != 200 {
            return None;
        }

        let mut body = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let mut read = 0u32;
            let read_ok = unsafe {
                WinHttpReadData(
                    request.0,
                    chunk.as_mut_ptr().cast(),
                    chunk.len() as u32,
                    &mut read,
                )
            };
            if read_ok == 0 {
                return None;
            }
            if read == 0 {
                break; // end of body
            }
            if body.len() + read as usize > max_body {
                return None;
            }
            body.extend_from_slice(&chunk[..read as usize]);
        }
        Some(body)
    }
}

// ------------------------------------------------------------ installing ---

/// The PowerShell handed to `-Command`: download the official installer to a
/// unique temp file and run it as a file, removing it afterwards.
/// Download-then-run-as-file rather than `irm … | iex`, because `iex` cannot
/// run a script with a `param()` block under Windows PowerShell 5.1 (the
/// fallback when `pwsh` is missing). `-UseBasicParsing` keeps 5.1 away from
/// its Internet Explorer DOM parser.
fn installer_script() -> String {
    [
        "$ErrorActionPreference = 'Stop'",
        "$p = Join-Path (Resolve-Path -LiteralPath $env:TEMP).Path ('tuck-install-' + [guid]::NewGuid().ToString('N') + '.ps1')",
        &format!(
            "try {{ irm {INSTALLER_URL} -UseBasicParsing -OutFile $p; & $p }} \
             finally {{ try {{ Remove-Item -LiteralPath $p -ErrorAction SilentlyContinue }} catch {{ }} }}"
        ),
    ]
    .join("; ")
}

/// `pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command <script>`
/// — hidden, non-interactive. The shell itself is resolved per platform.
fn installer_args() -> Vec<String> {
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-Command".into(),
        installer_script(),
    ]
}

/// Where the installer's transcript goes:
/// `%LOCALAPPDATA%\Tuck\update.log` (next to the installed exe).
pub fn update_log_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(INSTALL_DIR)
        .join("update.log")
}

/// Append one line to the updater log, creating its folder if needed.
pub fn append_update_log(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut out) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(out, "{line}");
    }
}

/// PowerShell 7 if it is on `PATH` (or its default install location — the
/// installer may have just added it), else Windows PowerShell 5.1. Always an
/// absolute path when known: a bare name would let a planted `pwsh.exe` in the
/// working directory hijack the call.
#[cfg(windows)]
fn shell() -> PathBuf {
    fn on_path(name: &str) -> Option<PathBuf> {
        let paths = std::env::var_os("PATH")?;
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    }
    fn in_dir(dir: Option<std::ffi::OsString>, rest: &[&str]) -> Option<PathBuf> {
        let mut path = PathBuf::from(dir?);
        path.extend(rest);
        path.is_file().then_some(path)
    }
    on_path("pwsh.exe")
        .or_else(|| {
            in_dir(
                std::env::var_os("ProgramFiles"),
                &["PowerShell", "7", "pwsh.exe"],
            )
        })
        .or_else(|| {
            in_dir(
                std::env::var_os("SystemRoot"),
                &["System32", "WindowsPowerShell", "v1.0", "powershell.exe"],
            )
        })
        .unwrap_or_else(|| PathBuf::from("powershell.exe"))
}

/// Spawn the official installer hidden, with its output appended to
/// `update.log` — a file, not a pipe: this process is gone by the time the
/// installer finishes, and a broken pipe under `ErrorActionPreference = Stop`
/// could abort the install. Returns the log path and child; the caller waits
/// on the child and records `InstallFailed` if it exits while Tuck is alive.
#[cfg(windows)]
pub fn spawn_installer(version: &str) -> Result<(PathBuf, std::process::Child), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let log = update_log_path();
    let spawn = (|| -> std::io::Result<std::process::Child> {
        if let Some(parent) = log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        use std::io::Write;
        writeln!(
            out,
            "=== Tuck {CURRENT}: installing v{version} — {} ===",
            update_timestamp()
        )?;
        let err = out.try_clone()?;
        std::process::Command::new(shell())
            .args(installer_args())
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
    })();
    spawn
        .map(|child| (log, child))
        .map_err(|e| format!("cannot start the update installer: {e}"))
}

#[cfg(windows)]
fn update_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => format!("unix {}", d.as_secs()),
        Err(_) => "unknown time".into(),
    }
}

#[cfg(not(windows))]
pub fn spawn_installer(_version: &str) -> Result<(PathBuf, std::process::Child), String> {
    Err("in-place updates are installed by tools/install.ps1 on Windows".into())
}

// ------------------------------------------------------------- UI view ----

/// Label of the install button and whether it can be clicked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallAction {
    pub label: String,
    pub enabled: bool,
}

/// What the frontend footer and banner show about updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateView {
    /// `unknown`, `checking`, `up_to_date`, `available`, `failed`,
    /// `installing` or `install_failed`.
    pub state: &'static str,
    /// The release version one can install (or tried to), `v` stripped.
    pub version: Option<String>,
    pub current: &'static str,
    /// One-line status for the footer.
    pub status: Option<String>,
    /// The install button, when there is one.
    pub install: Option<InstallAction>,
}

fn install_item(state: &State) -> Option<InstallAction> {
    let version = state.pending()?;
    Some(match state {
        State::Installing(_) => InstallAction {
            label: format!("Installing v{version}…"),
            enabled: false,
        },
        _ => InstallAction {
            label: format!("Install update v{version}"),
            enabled: true,
        },
    })
}

fn status_line(state: &State) -> Option<String> {
    Some(match state {
        State::Unknown => return None,
        State::Checking => "Checking for updates…".into(),
        State::UpToDate => format!("Up to date (v{CURRENT})"),
        State::Available(v) => format!("v{v} available (running v{CURRENT})"),
        State::Failed(why) => format!("Update check failed: {why}"),
        State::Installing(v) => format!("Installing v{v} — Tuck restarts when it is done"),
        State::InstallFailed(_) => {
            format!("Update did not complete — see update.log in %LOCALAPPDATA%\\{INSTALL_DIR}")
        }
    })
}

fn view(state: &State) -> UpdateView {
    let key = match state {
        State::Unknown => "unknown",
        State::Checking => "checking",
        State::UpToDate => "up_to_date",
        State::Available(_) => "available",
        State::Failed(_) => "failed",
        State::Installing(_) => "installing",
        State::InstallFailed(_) => "install_failed",
    };
    UpdateView {
        state: key,
        version: state.pending().map(str::to_string),
        current: CURRENT,
        status: status_line(state),
        install: install_item(state),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_versions_are_detected() {
        assert!(is_newer("v0.5.0", "0.4.9"));
        assert!(is_newer("0.4.2", "v0.4.1"));
        assert!(is_newer("1.0.0", "0.9.9"));
        assert!(is_newer("0.10.0", "v0.9.0")); // numeric, not lexicographic
    }

    #[test]
    fn same_older_and_garbage_are_not_newer() {
        assert!(!is_newer("v0.4.0", "0.4.0"));
        assert!(!is_newer("v0.3.9", "0.4.0"));
        assert!(!is_newer("garbage", "0.4.0"));
        assert!(!is_newer("v0.5.0-beta", "0.4.0"));
        assert!(!is_newer("", "0.4.0"));
    }

    #[test]
    fn release_json_yields_the_root_tag_name() {
        let json = r#"{
            "url": "https://api.github.com/repos/butageek/tuck/releases/1",
            "assets": [{"name": "tuck-0.20.0-win64.zip"}],
            "tag_name": "v0.20.1",
            "body": "mentions \"tag_name\" in prose"
        }"#;
        assert_eq!(latest_tag(json).unwrap(), "v0.20.1");
    }

    #[test]
    fn missing_or_empty_tag_is_an_error() {
        assert!(latest_tag("{}").is_err());
        assert!(latest_tag(r#"{"tag_name":"  "}"#).is_err());
        assert!(latest_tag("not json").is_err());
    }

    #[test]
    fn classify_handles_available_up_to_date_and_bad_tags() {
        assert_eq!(
            classify("v0.2.0", "0.1.1"),
            State::Available("0.2.0".into())
        );
        assert_eq!(classify("v0.1.1", "0.1.1"), State::UpToDate);
        assert_eq!(classify("v0.1.0", "0.1.1"), State::UpToDate);
        assert!(matches!(classify("nightly", "0.1.1"), State::Failed(_)));
        assert!(matches!(classify("v0.2.0-beta", "0.1.1"), State::Failed(_)));
    }

    #[test]
    fn install_script_downloads_to_temp_and_runs_as_a_file() {
        let script = installer_script();
        assert!(script.contains("tools/install.ps1"));
        assert!(script.contains("-OutFile"));
        assert!(script.contains("& $p"));
        assert!(script.contains("Remove-Item"));
        assert!(installer_args().contains(&"Bypass".to_string()));
    }

    #[test]
    fn updater_transitions_are_serialized() {
        let updater = Updater::default();
        assert_eq!(updater.state(), State::Unknown);

        let checking = updater.claim_checking().unwrap();
        assert_eq!(checking.state, "checking");
        assert!(updater.claim_checking().is_none(), "no duplicate checks");

        let available = updater.set(State::Available("0.2.0".into()));
        assert_eq!(available.state, "available");
        assert_eq!(available.version.as_deref(), Some("0.2.0"));
        assert_eq!(
            available.install,
            Some(InstallAction {
                label: "Install update v0.2.0".into(),
                enabled: true,
            })
        );

        let (version, installing) = updater.claim_installing().unwrap();
        assert_eq!(version, "0.2.0");
        assert_eq!(installing.state, "installing");
        assert!(updater.claim_installing().is_err(), "no double installs");
        assert!(
            updater.claim_checking().is_none(),
            "no check during install"
        );

        let failed = updater.set(State::InstallFailed("0.2.0".into()));
        assert_eq!(failed.state, "install_failed");
        assert!(failed.status.unwrap().contains("update.log"));
        assert_eq!(
            failed.install,
            Some(InstallAction {
                label: "Install update v0.2.0".into(),
                enabled: true,
            })
        );
    }

    #[test]
    fn unknown_has_no_status_or_action() {
        let view = view(&State::Unknown);
        assert_eq!(view.state, "unknown");
        assert_eq!(view.version, None);
        assert_eq!(view.status, None);
        assert_eq!(view.install, None);
    }
}
