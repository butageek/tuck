# Tuck

Minimal Windows desktop file/folder encryption tool. Select (or drag) one or
more files/folders, set a password, and Tuck writes a single `.tuck` file next
to each one. Select `.tuck` files to restore them. Tuck leaves the source in
place and asks before replacing an existing destination.

Tech: decoupled Rust core (`tuck-core`) + Tauri v2 GUI + NSIS installer.

## Install (Windows, no admin rights)

In PowerShell 7:

```powershell
irm https://raw.githubusercontent.com/butageek/tuck/main/tools/install.ps1 | iex
```

Downloads the latest release, verifies its SHA-256 against `SHA256SUMS.txt`,
installs to `%LOCALAPPDATA%\Tuck`, adds a Start Menu shortcut (Windows Search
finds "Tuck"), registers the `.tuck` file association and the right-click
context menus, and starts Tuck.

**Upgrade: the same command.** It detects the existing install, closes a
running Tuck, replaces the exe in place, and re-registers the shell
integration. Tuck also checks GitHub Releases for updates itself — see
[In-app updates](#in-app-updates).

**Uninstall:**

```powershell
irm https://raw.githubusercontent.com/butageek/tuck/main/tools/uninstall.ps1 | iex
```

The script removes the shortcut, association and context menus. In the install
folder it removes only `tuck.exe`, `tuck.exe.new`, `WebView2Loader.dll` and
`update.log`. Other DLLs stay in place. If you used `-InstallDir`, pass the
same folder to the uninstaller.

Windows PowerShell 5.1 cannot `iex` a script with a parameter block. There,
save the script and run it as a file (same form for `uninstall.ps1`):

```powershell
powershell -c "irm https://raw.githubusercontent.com/butageek/tuck/main/tools/install.ps1 -OutFile $env:TEMP\tuck-install.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\tuck-install.ps1"
```

Options — `-Version X.Y.Z`, `-DownloadUrl <https url>`, `-BinaryPath <tuck.exe>`,
`-ZipPath <zip>`, `-InstallDir <dir>`, `-AddToPath`, `-Force`, `-NoLaunch`,
`-SkipChecksum` — are documented at the top of [`tools/install.ps1`](tools/install.ps1).
The NSIS installer from the releases page installs the same way.

> Build-language note: Rust sources are English; the original product spec is
> in [`tuck_windows.md`](tuck_windows.md). The installer is offered in English
> and Simplified Chinese.

## Keeping your files safe

**Before encrypting**, save your work and pause any apps writing to the
selected files. Tuck stops if it detects a file growing or shrinking while
reading it. Changes that keep the same size can go undetected. If you see
`source changed while reading`, close the app writing to that file and retry.
Verify a restored copy before deleting your originals.

**When the destination exists**, Tuck offers three choices. For decryption,
it checks the password before showing the prompt.

- **Save as** keeps both copies and picks a free name such as
  `report (1).pdf` or `docs (1)`.
- **Overwrite** replaces a file with a file or a folder with a folder.
  Replacing a folder removes files that exist only in the old folder.
- **Cancel** stops the batch. Items already completed stay in place.

Tuck writes temporary output beside the destination. For a folder overwrite,
it moves the old folder aside until the complete replacement is in place.
If Tuck reports **replacement completed** but backup cleanup failed, the
restored folder is ready to use. The message gives the location of the
remaining old files. Check them before deleting that backup manually.

**Closing the window** during encryption or decryption requests cancellation
and waits for temporary files to be cleaned up. This can take a moment during
password processing. Force-quitting can leave partial output on disk,
including plaintext during decryption.

## Layout

```
crates/tuck-core/   Encryption engine (no GUI deps). Library + integration tests.
crates/tuck-cli/    Small CLI harness over the core (verification / smoke tests).
src-tauri/          Tauri v2 app: commands in src/main.rs, updater in src/update.rs, config in tauri.conf.json.
src-tauri/windows/  NSIS installer hooks (context-menu registration/removal).
tools/install.ps1   PowerShell 7 one-liner install/upgrade (mirrors the NSIS shell integration).
tools/uninstall.ps1 Matching one-liner uninstaller.
ui/                 Vanilla JS frontend (Vite). Single page.
windows/*.reg       Context-menu .reg files for portable (non-installer) use.
tools/make_icon.py  Stdlib-only icon generator (PNG + ICO).
```

## `.tuck` format & cryptography

```
Header (53 bytes, plaintext but bound into every chunk's AAD):
  magic "TUCK" | version u8=1 | kind u8 (1=file, 2=folder) | reserved u16
  | Argon2id m_cost u32le | t_cost u32le | p_cost u32le
  | salt_len u8=16 | salt[16] | nonce_prefix[16]
Chunks (64 KiB plaintext each):
  len u32le (= plaintext_len + 16-byte tag) | ciphertext + Poly1305 tag
  nonce = nonce_prefix[16] || counter u64le
  AAD   = header || counter u64le || is_final u8
```

- Key derivation: **Argon2id** (default 64 MiB, t=3, p=4; parameters stored in
  the header, sanity-capped on read). 16-byte random salt per file.
- Encryption: **XChaCha20-Poly1305** AEAD, streaming. The counter in nonce+AAD
  authenticates chunk order; the `is_final` AAD byte plus an end-of-stream
  check authenticates finalization — reordering, tampering, insertion,
  truncation, and appended garbage are all rejected.
- Folder payload (inside the encrypted stream): root name, entry count, then
  per entry: kind (dir/file), `/`-joined relative UTF-8 path, size, raw bytes.
  Empty folders/files and deep/Unicode nesting round-trip byte-for-byte.
  Symlinks are rejected rather than followed.
- Passwords and keys live in `zeroize::Zeroizing` buffers.
- Both writing and reading enforce a maximum of 1,000,000 folder entries,
  1,024 UTF-8 bytes for the root name and 4,096 UTF-8 bytes per relative
  path. Filesystem limits may be lower.
- A renamed `.tuck` still decrypts to its original root name (stored inside
  the encrypted payload). Wrong password and corruption are indistinguishable
  by design: both report "wrong password or corrupted .tuck file".

## Build

Prereqs: Rust, Node.js. On Windows also: WebView2 runtime (the installer can
download it) and, for a native build, the MSVC toolchain.

```sh
# Core engine + CLI tests
cargo test -p tuck-core -p tuck-cli

# Frontend
npm --prefix ui install
npm --prefix ui run build

# Desktop installer (NSIS) — always build via the Tauri CLI:
# a plain `cargo build` binary lacks the `custom-protocol` feature and
# would navigate to the dev URL instead of the embedded frontend.
npm --prefix ui install   # provides @tauri-apps/cli
npx --prefix ui tauri build --target x86_64-pc-windows-gnu --bundles nsis
#   (on a Windows host with the default MSVC target, plain `tauri build` suffices)
```

Cross-building the Windows installer from Linux works with the mingw-w64
toolchain and a `makensis` on PATH (the Tauri bundler shells out to it).

Output: `target/<triple>/release/bundle/nsis/Tuck_<version>_x64-setup.exe`.

CLI harness (password via `--password`, `--password-env VAR`, `$TUCK_PASSWORD`,
or stdin):

```sh
tuck-cli encrypt <path> [--overwrite|--rename]
tuck-cli decrypt <path.tuck> [--overwrite|--rename]
```

The CLI stops on an existing destination by default. Use `--rename` to keep
both copies or `--overwrite` to replace the destination. The value after
`--password` or `--password-env` is always treated as a value, even if it
looks like an option. Prefer stdin or an environment variable to avoid
putting passwords in shell history.

## In-app updates

On launch Tuck makes one best-effort `releases/latest` check against the
GitHub API after a short delay (it never blocks startup and never installs
anything without a click). The footer shows the running version, the updater
status and a **Check for updates** / **Install update vX** action. When a
newer release is available, a banner offers **Install update** or **Later**;
after a failed install it shows why and lets you retry.

Wait for file operations to finish before installing an update. Tuck blocks
in-app installation during encryption or decryption and prevents new file
operations while the installer runs.

Installing reuses the official [`tools/install.ps1`](tools/install.ps1) — the
same checksum-verified upgrade path as the one-liner — which stops Tuck,
replaces the exe, re-registers shell integration and relaunches the app. If
the installer exits while Tuck is still running (download/checksum failure),
the running version stays put and the transcript is in
`%LOCALAPPDATA%\Tuck\update.log`.

## Windows integration (installer)

The NSIS installer (per-user, `%LOCALAPPDATA%\Tuck`):

- Start Menu shortcut **Tuck** (Windows Search finds it).
- `.tuck` file association → launches Tuck with the file pre-filled (decrypt mode).
- Classic right-click entries (via `src-tauri/windows/installer-hooks.nsh`,
  using `SHCTX` so they land in the current user's hive):
  - files (`*\shell\Tuck`) and folders (`Directory\shell\Tuck`): **Tuck**
  - folder background (`Directory\Background\shell\Tuck`): **Tuck**
  - `.tuck` files (ProgId resolved at install time): **Decrypt with Tuck**
- CLI argument pre-fill: `Tuck.exe "<path>" ["<path>" ...]` (also how
  association/context-menu launches work; `.tuck` suffix auto-selects decrypt
  mode). A single-instance lock forwards extra launches to the open window, so
  selecting several files in Explorer adds them all to the same list. Dropping
  more files/folders later appends them to the list too.
- Uninstaller removes shortcuts, the association, and all context-menu keys.

For a portable install without the installer, merge
[`windows/context-menu.reg`](windows/context-menu.reg) (fix the paths first)
and remove with [`windows/remove-context-menu.reg`](windows/remove-context-menu.reg).

## Manual verification checklist (clean Windows machine)

1. Install `Tuck_*-setup.exe`; search "Tuck" in Windows Search → launches.
2. Drag a folder with Chinese-named nested files in → encrypt → move originals
   away → select the `.tuck` → decrypt → tree is byte-identical.
3. Wrong password → error, and no output/temp files appear.
4. Double-click a `.tuck` file → Tuck opens in decrypt mode, path pre-filled.
5. Right-click a file and a folder → **Tuck** entry opens the window pre-filled.
   Select several files and right-click **Tuck** → the existing window lists all
   of them (only one Tuck process/window). Drag additional files/folders in →
   they append to the list.
6. Encrypt when `<name>.tuck` already exists → Save as / Overwrite /
   Cancel prompt appears; same for decrypt onto an existing original.
   A wrong decrypt password errors immediately, with no prompt.
7. Footer shows `Tuck vX.Y.Z` and updater status; **Check for updates** works.
   With a newer release available, the banner offers Install update / Later;
   installing closes Tuck, confirms the checksum, relaunches the new version,
   and leaves a transcript in `%LOCALAPPDATA%\Tuck\update.log`.
8. Close the window during a large restore. Check that Tuck exits and leaves
   no partial plaintext or temporary output in the destination folder.
9. Uninstall via Settings → Start Menu entry, association, and context-menu
   entries are gone.

## MVP exclusions (by design)

No PQC/keypairs, no tray/daemon, no in-container browser or
decrypt-edit-reencrypt flow, no shredding, sync, accounts, or virtual drives.
