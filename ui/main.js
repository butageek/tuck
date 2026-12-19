import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";

const $ = (id) => document.getElementById(id);
const els = {
  dropZone: $("drop-zone"), dropHint: $("drop-hint"), selectedList: $("selected-list"),
  targetPreview: $("target-preview"), badge: $("mode-badge"), modeDesc: $("mode-desc"),
  password: $("password"),
  passwordConfirm: $("password-confirm"), confirmRow: $("confirm-row"),
  progressWrap: $("progress-wrap"), progressBar: $("progress-bar"), progressLabel: $("progress-label"),
  startBtn: $("start-btn"), cancelBtn: $("cancel-btn"), status: $("status"), error: $("error"),
  clearBtn: $("clear-selection"), browseFile: $("browse-file"), browseFolder: $("browse-folder"),
  modal: $("overwrite-modal"), modalText: $("overwrite-text"),
  updateBanner: $("update-banner"), updateTitle: $("update-title"), updateDetail: $("update-detail"),
  updateInstall: $("update-install"), updateDismiss: $("update-dismiss"),
  appVersion: $("app-version"), updateStatus: $("update-status"), updateAction: $("update-action"),
};

let selectedPaths = [];
let mode = null; // "encrypt" | "decrypt" | null
let previews = []; // Preview[] aligned with selectedPaths
let previewSeq = 0;
let running = false;
let deferredPaths = [];
let progressPrefix = "";
let updateView = null;
let dismissedUpdateKey = null;

function setError(msg) {
  els.error.textContent = msg || "";
  els.error.classList.toggle("hidden", !msg);
}
function setStatus(msg) {
  els.status.textContent = msg || "";
}
function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}
function baseName(p) {
  const parts = String(p).split(/[\\/]/).filter(Boolean);
  return parts.length ? parts[parts.length - 1] : String(p);
}
function isTuckPath(p) {
  return String(p).toLowerCase().endsWith(".tuck");
}
function computeMode(paths = selectedPaths) {
  if (!paths.length) return null;
  let tuckCount = 0;
  for (const p of paths) if (isTuckPath(p)) tuckCount++;
  if (tuckCount === paths.length) return "decrypt";
  if (tuckCount === 0) return "encrypt";
  return "mixed";
}

function refreshStartEnabled() {
  els.startBtn.disabled =
    running || selectedPaths.length === 0 || !mode || !els.password.value;
  els.startBtn.textContent = mode === "decrypt" ? "Decrypt" : "Encrypt";
  els.browseFile.disabled = running;
  els.browseFolder.disabled = running;
  els.clearBtn.disabled = running;
  for (const btn of els.selectedList.querySelectorAll("button.remove")) {
    btn.disabled = running;
  }
}

function renderSelection() {
  els.selectedList.textContent = "";
  for (const path of selectedPaths) {
    const li = document.createElement("li");
    const pathSpan = document.createElement("span");
    pathSpan.className = "path";
    pathSpan.textContent = path;
    pathSpan.title = path;
    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "remove";
    removeBtn.textContent = "×";
    removeBtn.title = "Remove";
    removeBtn.setAttribute("aria-label", `Remove ${path}`);
    removeBtn.disabled = running;
    removeBtn.addEventListener("click", () => removePath(path));
    li.append(pathSpan, removeBtn);
    els.selectedList.append(li);
  }
  const hasSelection = selectedPaths.length > 0;
  els.selectedList.classList.toggle("hidden", !hasSelection);
  els.dropHint.classList.toggle("hidden", hasSelection);
  els.clearBtn.classList.toggle("hidden", !hasSelection);
}

function renderTargetPreview() {
  if (!previews.length) {
    els.targetPreview.textContent = "";
    return;
  }
  if (previews.length === 1) {
    const pv = previews[0];
    els.targetPreview.textContent = `Output: ${pv.target_path}` +
      (pv.target_exists ? " (already exists)" : "");
    return;
  }
  const existing = previews.filter((pv) => pv.target_exists).length;
  let text = `Outputs: ${previews.length} items next to each source`;
  if (existing > 0) {
    text += existing === 1 ? " (1 already exists)" : ` (${existing} already exist)`;
  }
  els.targetPreview.textContent = text;
}

// Fast, password-free preview (mode/target guess). Never runs Argon2.
async function refreshPreview() {
  const paths = selectedPaths.slice();
  const seq = ++previewSeq;
  if (!paths.length || computeMode(paths) === "mixed") {
    previews = [];
    renderTargetPreview();
    refreshStartEnabled();
    return;
  }
  const results = await Promise.all(
    paths.map((path) =>
      invoke("preview_path", { path }).then(
        (pv) => ({ ok: true, pv }),
        (err) => ({ ok: false, err })
      )
    )
  );
  if (seq !== previewSeq) return;
  const failed = results.find((r) => !r.ok);
  if (failed) {
    previews = [];
    renderTargetPreview();
    setError(String(failed.err));
    refreshStartEnabled();
    return;
  }
  previews = results.map((r) => r.pv);
  setError("");
  renderTargetPreview();
  refreshStartEnabled();
}

function applySelectionState() {
  const computed = computeMode();
  mode = computed === "mixed" ? null : computed;
  renderSelection();
  if (mode) document.body.dataset.mode = mode;
  else delete document.body.dataset.mode;
  if (mode === "decrypt") {
    els.badge.textContent = "Decrypt mode";
    els.modeDesc.textContent =
      "Decrypting selected .tuck files: enter the password. Each original is restored next to its .tuck file.";
  } else if (mode === "encrypt") {
    els.badge.textContent = "Encrypt mode";
    els.modeDesc.textContent =
      "Encrypting selected items: enter and confirm a password. Each item becomes a .tuck file next to its source.";
  } else {
    els.badge.textContent = "";
  }
  els.badge.classList.toggle("hidden", !mode);
  els.modeDesc.classList.toggle("hidden", !mode);
  els.confirmRow.classList.toggle("hidden", mode === "decrypt");
  if (computed === "mixed") {
    previewSeq++;
    previews = [];
    renderTargetPreview();
    setError("Select either .tuck files to decrypt or other files/folders to encrypt, not both.");
    refreshStartEnabled();
    return;
  }
  refreshStartEnabled();
  if (!selectedPaths.length) {
    previewSeq++;
    previews = [];
    renderTargetPreview();
    return;
  }
  refreshPreview();
}

function addPaths(paths) {
  const list = (Array.isArray(paths) ? paths : [paths])
    .filter((p) => typeof p === "string" && p.trim().length > 0);
  if (!list.length) return;
  if (running) {
    deferredPaths.push(...list);
    return;
  }
  let added = false;
  for (const p of list) {
    if (!selectedPaths.includes(p)) {
      selectedPaths.push(p);
      added = true;
    }
  }
  if (!added) return;
  setStatus(""); setError("");
  applySelectionState();
}

function removePath(path) {
  if (running) return;
  const idx = selectedPaths.indexOf(path);
  if (idx === -1) return;
  selectedPaths.splice(idx, 1);
  setStatus(""); setError("");
  applySelectionState();
}

function clearSelection() {
  if (running) return;
  selectedPaths = [];
  setStatus(""); setError("");
  applySelectionState();
}

function flushDeferredPaths() {
  if (!deferredPaths.length) return;
  const list = deferredPaths;
  deferredPaths = [];
  addPaths(list);
}

// Returns "rename" | "overwrite" | null (cancel).
function askConflict(target, renamed) {
  return new Promise((resolve) => {
    els.modalText.textContent =
      `Target already exists:\n${target}\n\nCreate a new file as:\n${renamed}\nor overwrite the existing file?`;
    const renameBtn = $("conflict-rename");
    renameBtn.textContent = `Save as ${baseName(renamed)}`;
    els.modal.classList.remove("hidden");
    const finish = (v) => {
      els.modal.classList.add("hidden");
      $("conflict-rename").onclick = null;
      $("conflict-overwrite").onclick = null;
      $("conflict-cancel").onclick = null;
      resolve(v);
    };
    renameBtn.onclick = () => finish("rename");
    $("conflict-overwrite").onclick = () => finish("overwrite");
    $("conflict-cancel").onclick = () => finish(null);
    renameBtn.focus();
  });
}

function itemError(path, err, total) {
  return total > 1 ? `${baseName(path)}: ${err}` : String(err);
}

function completedStatus(completed, total) {
  if (!completed.length) return "";
  if (completed.length === total) {
    return completed.length === 1 ? `Done: ${completed[0]}` : `Done: ${completed.length} items`;
  }
  return `Completed ${completed.length} of ${total} items.`;
}

async function start() {
  if (running || selectedPaths.length === 0 || !mode) return;
  const password = els.password.value;
  if (!password) { setError("Enter a password."); return; }
  if (mode === "encrypt" && password !== els.passwordConfirm.value) {
    setError("Passwords do not match."); return;
  }
  const pathsAtStart = selectedPaths.slice();
  const modeAtStart = mode;
  const total = pathsAtStart.length;
  const completed = [];
  let succeededAll = false;
  running = true;
  setError(""); setStatus("");
  refreshStartEnabled();
  try {
    for (let i = 0; i < total; i++) {
      const path = pathsAtStart[i];
      // Authoritative inspection at click time. For decrypt this verifies
      // the password first: a wrong password errors here, before any modal.
      let pv;
      try {
        pv = modeAtStart === "decrypt"
          ? await invoke("inspect_tuck_cmd", { path, password })
          : await invoke("preview_path", { path });
      } catch (e) {
        setError(itemError(path, e, total));
        setStatus(completedStatus(completed, total));
        return;
      }

      let conflict = "fail";
      if (pv.target_exists) {
        const choice = await askConflict(pv.target_path, pv.renamed_target_path);
        if (!choice) {
          setStatus(completedStatus(completed, total));
          return;
        }
        conflict = choice;
      }

      progressPrefix = total > 1 ? `${i + 1}/${total} ${baseName(path)}` : "";
      els.progressWrap.classList.remove("hidden");
      els.progressBar.style.width = "0%";
      els.progressLabel.textContent = "";
      els.cancelBtn.classList.remove("hidden");
      try {
        const out = modeAtStart === "decrypt"
          ? await invoke("decrypt_path_cmd", { path, password, conflict })
          : await invoke("encrypt_path_cmd", { path, password, conflict });
        completed.push(out);
      } catch (e) {
        setError(itemError(path, e, total));
        setStatus(completedStatus(completed, total));
        return;
      } finally {
        els.cancelBtn.classList.add("hidden");
        els.progressWrap.classList.add("hidden");
        progressPrefix = "";
      }
    }
    setStatus(completedStatus(completed, total));
    succeededAll = true;
  } finally {
    running = false;
    if (succeededAll) {
      resetPasswordFields();
      selectedPaths = [];
      setError("");
      applySelectionState();
    }
    refreshStartEnabled();
    flushDeferredPaths();
  }
}

// --- updater UI ---
function updateBannerKey(view) {
  if (!view) return null;
  if (view.state === "available" || view.state === "install_failed") {
    return `${view.state}:${view.version || ""}`;
  }
  return null;
}

function renderUpdate() {
  const view = updateView;
  if (!view) {
    els.appVersion.textContent = "Tuck";
    els.updateStatus.textContent = "";
    els.updateStatus.classList.remove("is-error");
    els.updateAction.textContent = "Check for updates";
    els.updateAction.disabled = false;
    els.updateBanner.classList.add("hidden");
    return;
  }
  els.appVersion.textContent = `Tuck v${view.current}`;
  els.updateStatus.textContent = view.status || "";
  els.updateStatus.classList.toggle("is-error", view.state === "install_failed");
  if (view.install) {
    els.updateAction.textContent = view.install.label;
    els.updateAction.disabled = !view.install.enabled;
  } else {
    els.updateAction.textContent = view.state === "checking" ? "Checking…" : "Check for updates";
    els.updateAction.disabled = view.state === "checking";
  }

  const key = updateBannerKey(view);
  const dismissed = key !== null && key === dismissedUpdateKey;
  let banner = null;
  if (view.state === "available" && !dismissed) {
    banner = {
      tone: "",
      title: `Tuck v${view.version} is available`,
      detail: `You are running v${view.current}. The update installs in place and restarts Tuck.`,
      installLabel: view.install ? view.install.label : `Install update v${view.version}`,
      installEnabled: Boolean(view.install && view.install.enabled),
      installVisible: true,
      dismissLabel: "Later",
      dismissVisible: true,
    };
  } else if (view.state === "installing") {
    banner = {
      tone: "is-installing",
      title: `Installing Tuck v${view.version}…`,
      detail: "Tuck closes, replaces itself, and reopens when the installer finishes.",
      installVisible: false,
      dismissVisible: false,
    };
  } else if (view.state === "install_failed" && !dismissed) {
    banner = {
      tone: "is-error",
      title: `Update to v${view.version} did not complete`,
      detail: `Tuck is still running v${view.current}. See update.log in %LOCALAPPDATA%\\Tuck for details.`,
      installLabel: "Try again",
      installEnabled: true,
      installVisible: true,
      dismissLabel: "Dismiss",
      dismissVisible: true,
    };
  }
  els.updateBanner.classList.toggle("hidden", !banner);
  els.updateBanner.classList.toggle("is-error", Boolean(banner && banner.tone === "is-error"));
  els.updateBanner.classList.toggle("is-installing", Boolean(banner && banner.tone === "is-installing"));
  if (banner) {
    els.updateTitle.textContent = banner.title;
    els.updateDetail.textContent = banner.detail;
    els.updateInstall.classList.toggle("hidden", !banner.installVisible);
    if (banner.installVisible) {
      els.updateInstall.textContent = banner.installLabel;
      els.updateInstall.disabled = !banner.installEnabled;
    }
    els.updateDismiss.classList.toggle("hidden", !banner.dismissVisible);
    if (banner.dismissVisible) els.updateDismiss.textContent = banner.dismissLabel;
  }
}

async function checkForUpdates() {
  try {
    await invoke("check_for_updates");
  } catch (e) {
    els.updateStatus.textContent = String(e);
    els.updateStatus.classList.add("is-error");
  }
}

async function installUpdate() {
  if (!updateView || !updateView.install || !updateView.install.enabled) return;
  try {
    await invoke("install_update");
  } catch (e) {
    els.updateStatus.textContent = String(e);
    els.updateStatus.classList.add("is-error");
  }
}

els.updateAction.addEventListener("click", () => {
  if (updateView && updateView.install && updateView.install.enabled) installUpdate();
  else checkForUpdates();
});
els.updateInstall.addEventListener("click", installUpdate);
els.updateDismiss.addEventListener("click", () => {
  const key = updateBannerKey(updateView);
  if (key) {
    dismissedUpdateKey = key;
    renderUpdate();
  }
});

// --- wiring ---
els.browseFile.addEventListener("click", async () => {
  if (running) return;
  const picked = await open({ multiple: true, directory: false });
  if (picked) addPaths(Array.isArray(picked) ? picked : [picked]);
});
els.browseFolder.addEventListener("click", async () => {
  if (running) return;
  const picked = await open({ multiple: true, directory: true });
  if (picked) addPaths(Array.isArray(picked) ? picked : [picked]);
});
els.clearBtn.addEventListener("click", clearSelection);
els.startBtn.addEventListener("click", start);
els.cancelBtn.addEventListener("click", async () => { await invoke("cancel_operation"); });
// Typing a password must NOT trigger Argon2 previews (freezes UI, flashes
// false errors). Decrypt inspection runs only on Decrypt click (start()).
els.password.addEventListener("input", refreshStartEnabled);
els.passwordConfirm.addEventListener("input", refreshStartEnabled);

function onPasswordKeydown(event) {
  if (event.key === "Enter" && !event.isComposing) {
    event.preventDefault();
    if (!els.startBtn.disabled) start();
  }
}
els.password.addEventListener("keydown", onPasswordKeydown);
els.passwordConfirm.addEventListener("keydown", onPasswordKeydown);

function setPasswordRevealed(btnId, input, show) {
  const btn = $(btnId);
  input.type = show ? "text" : "password";
  btn.classList.toggle("revealed", show);
  btn.setAttribute("aria-pressed", String(show));
  btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
  btn.title = show ? "Hide password" : "Show password";
}

function resetPasswordFields() {
  els.password.value = "";
  els.passwordConfirm.value = "";
  setPasswordRevealed("toggle-password", els.password, false);
  setPasswordRevealed("toggle-confirm", els.passwordConfirm, false);
}

function wireToggle(btnId, input) {
  const btn = $(btnId);
  // Keep focus in the input while clicking the eye button.
  btn.addEventListener("mousedown", (event) => event.preventDefault());
  btn.addEventListener("click", () => {
    const show = input.type === "password";
    setPasswordRevealed(btnId, input, show);
    input.focus({ preventScroll: true });
  });
}
wireToggle("toggle-password", els.password);
wireToggle("toggle-confirm", els.passwordConfirm);

// Drag & drop (Tauri webview events). Additional drops append to the list.
getCurrentWebview().onDragDropEvent((event) => {
  const p = event.payload;
  if (p.type === "over" || p.type === "enter") els.dropZone.classList.add("drag-over");
  else if (p.type === "leave" || p.type === "cancel") els.dropZone.classList.remove("drag-over");
  else if (p.type === "drop") {
    els.dropZone.classList.remove("drag-over");
    if (Array.isArray(p.paths) && p.paths.length) addPaths(p.paths);
  }
}).catch(() => {});

// Update state: startup check, manual checks and install progress.
async function initUpdateState() {
  try {
    await listen("tuck-update", (event) => {
      updateView = event.payload;
      renderUpdate();
    });
  } catch {}
  try {
    updateView = await invoke("update_state");
    renderUpdate();
  } catch {}
}

// Progress events from the Rust core
listen("tuck-progress", (event) => {
  const { done, total } = event.payload;
  const prefix = progressPrefix ? `${progressPrefix} — ` : "";
  if (total > 0) {
    const pct = Math.min(100, (done * 100) / total);
    els.progressBar.style.width = `${pct}%`;
    els.progressLabel.textContent = `${prefix}${fmtBytes(done)} / ${fmtBytes(total)} (${pct.toFixed(0)}%)`;
  } else {
    els.progressBar.style.width = "100%";
    els.progressLabel.textContent = `${prefix}Working…`;
  }
}).catch(() => {});

// Paths from the initial launch (file association / context menu) and from
// secondary launches forwarded by the single-instance plugin.
async function initIncomingPaths() {
  try {
    await listen("tuck-paths", (event) => {
      const paths = event.payload;
      if (Array.isArray(paths) && paths.length) addPaths(paths);
    });
  } catch {}
  try {
    const paths = await invoke("frontend_ready");
    if (Array.isArray(paths) && paths.length) addPaths(paths);
  } catch {}
}
initIncomingPaths();
initUpdateState();
renderUpdate();

refreshStartEnabled();
