import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";

const $ = (id) => document.getElementById(id);
const els = {
  dropZone: $("drop-zone"), dropHint: $("drop-hint"), selectedPath: $("selected-path"),
  targetPreview: $("target-preview"), badge: $("mode-badge"), password: $("password"),
  passwordConfirm: $("password-confirm"), confirmRow: $("confirm-row"),
  progressWrap: $("progress-wrap"), progressBar: $("progress-bar"), progressLabel: $("progress-label"),
  startBtn: $("start-btn"), cancelBtn: $("cancel-btn"), status: $("status"), error: $("error"),
  clearBtn: $("clear-selection"),
  modal: $("overwrite-modal"), modalText: $("overwrite-text"),
};

let selectedPath = null; // string
let mode = null; // "encrypt" | "decrypt"
let preview = null; // {mode, target_path, renamed_target_path, target_exists, kind}
let previewSeq = 0;
let running = false;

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

function refreshStartEnabled() {
  els.startBtn.disabled = running || !selectedPath || !els.password.value;
  els.startBtn.textContent = mode === "decrypt" ? "Decrypt" : "Encrypt";
}

function applyPreview(pv) {
  preview = pv;
  mode = pv.mode;
  els.badge.textContent = mode === "decrypt" ? "Decrypt .tuck" : "Encrypt";
  els.badge.classList.remove("hidden");
  els.confirmRow.classList.toggle("hidden", mode === "decrypt");
  els.targetPreview.textContent = `Output: ${pv.target_path}` +
    (pv.target_exists ? " (already exists)" : "");
}

// Fast, password-free preview (mode/target guess). Never runs Argon2.
async function refreshPreview() {
  if (!selectedPath) return;
  const seq = ++previewSeq;
  const pathAtCall = selectedPath;
  try {
    const pv = await invoke("preview_path", { path: pathAtCall });
    if (seq !== previewSeq || selectedPath !== pathAtCall) return;
    applyPreview(pv);
    setError("");
  } catch (e) {
    if (seq !== previewSeq || selectedPath !== pathAtCall) return;
    preview = null;
    mode = pathAtCall.toLowerCase().endsWith(".tuck") ? "decrypt" : "encrypt";
    els.badge.textContent = mode === "decrypt" ? "Decrypt .tuck" : "Encrypt";
    els.badge.classList.remove("hidden");
    els.confirmRow.classList.toggle("hidden", mode === "decrypt");
    els.targetPreview.textContent = "";
    setError(String(e));
  }
  refreshStartEnabled();
}

async function selectPath(path) {
  if (!path) return;
  selectedPath = path;
  preview = null;
  els.selectedPath.textContent = path;
  els.selectedPath.classList.remove("hidden");
  els.dropHint.classList.add("hidden");
  els.clearBtn.classList.remove("hidden");
  setStatus(""); setError("");
  await refreshPreview();
}

function clearSelection() {
  selectedPath = null; mode = null; preview = null;
  previewSeq++;
  els.selectedPath.classList.add("hidden");
  els.dropHint.classList.remove("hidden");
  els.targetPreview.textContent = "";
  els.badge.classList.add("hidden");
  els.clearBtn.classList.add("hidden");
  els.confirmRow.classList.remove("hidden");
  refreshStartEnabled();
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

async function start() {
  if (running || !selectedPath) return;
  const password = els.password.value;
  if (!password) { setError("Enter a password."); return; }
  if (mode === "encrypt" && password !== els.passwordConfirm.value) {
    setError("Passwords do not match."); return;
  }
  const pathAtStart = selectedPath;
  const modeAtStart = mode;
  running = true;
  refreshStartEnabled();
  try {
    // Authoritative inspection at click time. For decrypt this verifies
    // the password first: a wrong password errors here, before any modal.
    let pv;
    if (modeAtStart === "decrypt") {
      try {
        pv = await invoke("inspect_tuck_cmd", { path: pathAtStart, password });
      } catch (e) {
        if (selectedPath === pathAtStart) setError(String(e));
        return;
      }
    } else {
      await refreshPreview();
      pv = preview;
    }
    if (selectedPath !== pathAtStart || !pv) return;

    let conflict = "fail";
    if (pv.target_exists) {
      els.progressWrap.classList.add("hidden");
      const choice = await askConflict(pv.target_path, pv.renamed_target_path);
      if (!choice || selectedPath !== pathAtStart) return;
      conflict = choice;
    }
    setError(""); setStatus("");
    els.progressWrap.classList.remove("hidden");
    els.progressBar.style.width = "0%";
    els.cancelBtn.classList.remove("hidden");
    try {
      const out = modeAtStart === "decrypt"
        ? await invoke("decrypt_path_cmd", { path: pathAtStart, password, conflict })
        : await invoke("encrypt_path_cmd", { path: pathAtStart, password, conflict });
      setStatus(`Done: ${out}`);
      els.password.value = "";
      els.passwordConfirm.value = "";
      if (selectedPath === pathAtStart) await refreshPreview();
    } catch (e) {
      if (selectedPath === pathAtStart) setError(String(e));
    } finally {
      els.cancelBtn.classList.add("hidden");
      els.progressWrap.classList.add("hidden");
    }
  } finally {
    running = false;
    refreshStartEnabled();
  }
}

// --- wiring ---
$("browse-file").addEventListener("click", async () => {
  const p = await open({ multiple: false, directory: false });
  if (p) selectPath(p);
});
$("browse-folder").addEventListener("click", async () => {
  const p = await open({ multiple: false, directory: true });
  if (p) selectPath(p);
});
els.clearBtn.addEventListener("click", clearSelection);
els.startBtn.addEventListener("click", start);
els.cancelBtn.addEventListener("click", async () => { await invoke("cancel_operation"); });
// Typing a password must NOT trigger Argon2 previews (freezes UI, flashes
// false errors). Decrypt inspection runs only on Decrypt click (start()).
els.password.addEventListener("input", refreshStartEnabled);
els.passwordConfirm.addEventListener("input", refreshStartEnabled);

function wireToggle(btnId, input) {
  $(btnId).addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $(btnId).textContent = show ? "Hide" : "Show";
  });
}
wireToggle("toggle-password", els.password);
wireToggle("toggle-confirm", els.passwordConfirm);

// Drag & drop (Tauri webview events)
getCurrentWebview().onDragDropEvent((event) => {
  const p = event.payload;
  if (p.type === "over" || p.type === "enter") els.dropZone.classList.add("drag-over");
  else if (p.type === "leave" || p.type === "cancel") els.dropZone.classList.remove("drag-over");
  else if (p.type === "drop") {
    els.dropZone.classList.remove("drag-over");
    if (p.paths && p.paths.length > 0) selectPath(p.paths[0]);
  }
}).catch(() => {});

// Progress events from the Rust core
listen("tuck-progress", (event) => {
  const { done, total } = event.payload;
  if (total > 0) {
    const pct = Math.min(100, (done * 100) / total);
    els.progressBar.style.width = `${pct}%`;
    els.progressLabel.textContent = `${fmtBytes(done)} / ${fmtBytes(total)} (${pct.toFixed(0)}%)`;
  } else {
    els.progressBar.style.width = "100%";
    els.progressLabel.textContent = "Working…";
  }
}).catch(() => {});

// File-association / context-menu launch argument
invoke("initial_path").then((p) => { if (p) selectPath(p); }).catch(() => {});

refreshStartEnabled();
