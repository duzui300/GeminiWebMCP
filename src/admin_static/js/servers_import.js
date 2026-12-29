import { state, $, setState } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { showToast } from "./ui_helpers.js";
import { loadOverview } from "./overview.js";

let importDebounceTimer = null;
let loadServersCallback = null;
let showReloadBannerCallback = null;

export function setImportCallbacks({ loadServers, showReloadBanner } = {}) {
  if (loadServers !== undefined) {
    loadServersCallback = typeof loadServers === "function" ? loadServers : null;
  }
  if (showReloadBanner !== undefined) {
    showReloadBannerCallback = typeof showReloadBanner === "function" ? showReloadBanner : null;
  }
}

// ---------------------------------------------------------------------------
// Split-Pane Import: Live JSON Validation, Preflight Diff & Replace Guard
// ---------------------------------------------------------------------------

function resetImportDiffPanel(message = "Enter valid mcpServers JSON or click Preview (Dry-Run) to inspect changes.") {
  setState("importLastPreview", null);
  $("import-diff-summary").textContent = "+0 / ~0 / -0";
  $("import-error-list").classList.add("hidden");
  $("import-error-list").textContent = "";
  $("import-renamed-section").classList.add("hidden");
  $("import-renamed-list").textContent = "";
  $("import-warnings-section").classList.add("hidden");
  $("import-warnings-list").textContent = "";
  $("import-replace-guard").classList.add("hidden");
  $("import-confirm-replace").checked = false;
  $("btn-import-confirm-apply").disabled = true;
  const rows = $("import-diff-rows");
  rows.textContent = "";
  const empty = document.createElement("div");
  empty.className = "empty-cell";
  empty.textContent = message;
  rows.appendChild(empty);
}

function renderImportRenamedSection(renamed) {
  const entries = Object.entries(renamed);
  const sec = $("import-renamed-section");
  const list = $("import-renamed-list");
  list.textContent = "";
  entries.forEach(([rawKey, slug]) => {
    const div = document.createElement("div");
    div.className = "import-renamed-item";
    div.textContent = `${rawKey} -> ${slug}`;
    list.appendChild(div);
  });
  sec.classList.toggle("hidden", entries.length === 0);
}

function appendImportDiffRow(rowsWrap, cls, label, badgeText) {
  const row = document.createElement("div");
  row.className = `import-diff-row ${cls}`;
  const span = document.createElement("span");
  span.textContent = label;
  const b = document.createElement("span");
  b.className = "import-diff-badge";
  b.textContent = badgeText;
  row.appendChild(span);
  row.appendChild(b);
  rowsWrap.appendChild(row);
}

function formatDefaultServerChange(chg) {
  if (typeof chg === "string") return chg;
  if (chg && typeof chg === "object") {
    const fromVal = chg.from ?? chg.previous ?? chg.old ?? "none";
    const toVal = chg.to ?? chg.next ?? chg.new ?? "none";
    return `${fromVal} -> ${toVal}`;
  }
  return "";
}

function renderImportDiffRows(d) {
  const rowsWrap = $("import-diff-rows");
  rowsWrap.textContent = "";
  const added = d.added || [];
  const overwritten = d.overwritten || [];
  const unchanged = d.unchanged || [];
  const removed = d.removed || [];
  const droppedBundles = d.dropped_bundles || [];

  if (added.length > 0) appendImportDiffRow(rowsWrap, "is-added", `ADDED (${added.length}): ${added.join(", ")}`, `+${added.length}`);
  if (overwritten.length > 0) {
    const owDesc = overwritten.map((item) => {
      if (typeof item === "string") return item;
      const fields = (item.changed_fields || []).join(", ");
      return fields ? `${item.id} (${fields})` : item.id;
    }).join(", ");
    appendImportDiffRow(rowsWrap, "is-overwritten", `OVERWRITTEN (${overwritten.length}): ${owDesc}`, `~${overwritten.length}`);
  }
  if (unchanged.length > 0) appendImportDiffRow(rowsWrap, "is-overwritten", `UNCHANGED (${unchanged.length}): ${unchanged.join(", ")}`, `=${unchanged.length}`);
  if (removed.length > 0) appendImportDiffRow(rowsWrap, "is-removed", `REMOVED (${removed.length}): ${removed.join(", ")}`, `-${removed.length}`);
  if (droppedBundles.length > 0) {
    const dbDesc = droppedBundles.map((b) => (typeof b === "string" ? b : `${b.id}${b.reason ? ` (${b.reason})` : ""}`)).join(", ");
    appendImportDiffRow(rowsWrap, "is-removed", `DROPPED BUNDLES (${droppedBundles.length}): ${dbDesc}`, `-${droppedBundles.length} BUNDLE${droppedBundles.length === 1 ? "" : "S"}`);
  }
  if (d.default_server_change) {
    const desc = formatDefaultServerChange(d.default_server_change);
    if (desc) appendImportDiffRow(rowsWrap, "is-overwritten", `DEFAULT SERVER CHANGE: ${desc}`, "DEFAULT");
  }
  if (rowsWrap.children.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-cell";
    empty.textContent = "No changes detected.";
    rowsWrap.appendChild(empty);
  }
}

function renderImportWarningsAndGuard(warnings, removed, droppedBundles) {
  const warnSec = $("import-warnings-section");
  const warnList = $("import-warnings-list");
  warnList.textContent = "";
  warnings.forEach((w) => {
    const li = document.createElement("li");
    li.className = "import-warning-item";
    li.textContent = typeof w === "string" ? w : (w.message || "");
    warnList.appendChild(li);
  });
  warnSec.classList.toggle("hidden", warnings.length === 0);

  const guard = $("import-replace-guard");
  const needsReplaceConfirm = $("import-mode").value === "replace" && removed.length > 0;
  const needsBundleConfirm = droppedBundles.length > 0;
  if (needsReplaceConfirm || needsBundleConfirm) {
    const parts = [];
    if (needsReplaceConfirm) parts.push(`removing ${removed.length} existing server${removed.length === 1 ? "" : "s"} (${removed.join(", ")})`);
    if (needsBundleConfirm) {
      const bIds = droppedBundles.map((b) => (typeof b === "string" ? b : b.id)).join(", ");
      parts.push(`dropping ${droppedBundles.length} virtual bundle${droppedBundles.length === 1 ? "" : "s"} (${bIds})`);
    }
    $("import-replace-guard-text").textContent = `Confirm ${parts.join(" and ")}`;
    guard.classList.remove("hidden");
    $("btn-import-confirm-apply").disabled = !$("import-confirm-replace").checked;
  } else {
    guard.classList.add("hidden");
    $("import-confirm-replace").checked = false;
    $("btn-import-confirm-apply").disabled = true;
  }
}

function renderImportDiffPreview(d) {
  setState("importLastPreview", d);
  $("import-error-list").classList.add("hidden");
  $("import-error-list").textContent = "";

  const added = d.added || [];
  const overwritten = d.overwritten || [];
  const removed = d.removed || [];
  $("import-diff-summary").textContent = `+${added.length} / ~${overwritten.length} / -${removed.length}`;
  const badge = $("import-dryrun-badge");
  if (badge) badge.textContent = d.dry_run ? "DRY-RUN ACTIVE" : "IMPORTED";

  renderImportRenamedSection(d.renamed_ids || {});
  renderImportDiffRows(d);
  renderImportWarningsAndGuard(d.warnings || [], removed, d.dropped_bundles || []);
}

function validateImportJsonLive() {
  const raw = $("import-json-input").value.trim();
  const statusEl = $("import-json-status");
  const countEl = $("import-server-count");
  const applyBtn = $("btn-import-apply");
  const previewBtn = $("btn-import-preview");

  if (!raw) {
    statusEl.textContent = "Paste JSON to validate";
    statusEl.className = "import-json-status text-muted";
    countEl.textContent = "0 servers detected";
    applyBtn.disabled = true;
    previewBtn.disabled = true;
    resetImportDiffPanel();
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    statusEl.textContent = `● Invalid JSON: ${e.message}`;
    statusEl.className = "import-json-status is-invalid";
    countEl.textContent = "0 servers detected";
    applyBtn.disabled = true;
    previewBtn.disabled = true;
    resetImportDiffPanel("Fix JSON syntax errors to preview diff.");
    return null;
  }

  const srvObj =
    parsed &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    parsed.mcpServers &&
    typeof parsed.mcpServers === "object" &&
    !Array.isArray(parsed.mcpServers)
      ? parsed.mcpServers
      : null;
  const count = srvObj ? Object.keys(srvObj).length : 0;

  if (!srvObj || count === 0) {
    statusEl.textContent = '● Missing non-empty "mcpServers" object';
    statusEl.className = "import-json-status is-invalid";
    countEl.textContent = "0 servers detected";
    applyBtn.disabled = true;
    previewBtn.disabled = true;
    resetImportDiffPanel('JSON must contain a non-empty "mcpServers" object.');
    return null;
  }

  statusEl.textContent = "● Valid JSON";
  statusEl.className = "import-json-status is-valid";
  countEl.textContent = `${count} server${count === 1 ? "" : "s"} detected`;
  applyBtn.disabled = false;
  previewBtn.disabled = false;
  return parsed;
}

export function scheduleImportPreview() {
  const parsed = validateImportJsonLive();
  if (importDebounceTimer) clearTimeout(importDebounceTimer);
  if (!parsed) return;
  importDebounceTimer = setTimeout(() => {
    runImport(true);
  }, 350);
}

async function handleImportSuccess(d, dryRun, out) {
  renderImportDiffPreview(d);
  out.classList.remove("hidden");
  out.textContent = `${dryRun ? "[DRY-RUN]" : "[IMPORTED]"} ${d.imported_ids.length} server(s). Default: ${d.default_server}.`;
  if (dryRun) return;
  $("import-confirm-replace").checked = false;
  $("btn-import-confirm-apply").disabled = true;
  if (showReloadBannerCallback) {
    showReloadBannerCallback(d.reload, `Imported ${d.imported_ids.length} server(s)`);
  }
  showToast(`Imported ${d.imported_ids.length} server(s)`);
  await Promise.all([
    loadServersCallback ? loadServersCallback() : Promise.resolve(),
    loadOverview(),
  ]);
}

function handleImportError(res, out, errBox) {
  resetImportDiffPanel("Fix validation errors above to preview diff.");
  if (out) {
    out.textContent = "";
    out.classList.add("hidden");
  }
  const applyBtn = $("btn-import-apply");
  if (applyBtn) applyBtn.disabled = true;
  const errs = (res.data && Array.isArray(res.data.errors)) ? res.data.errors : [];
  errBox.textContent = "";
  if (errs.length > 0) {
    errs.forEach((e) => {
      const div = document.createElement("div");
      div.textContent = (e && e.message) ? String(e.message) : String(e);
      errBox.appendChild(div);
    });
  } else {
    errBox.textContent = formatApiError(res, "Import failed");
  }
  errBox.classList.remove("hidden");
}

function importRequiresConfirmation(mode) {
  const lastRemoved = (state.importLastPreview && state.importLastPreview.removed) || [];
  const lastDroppedBundles = (state.importLastPreview && state.importLastPreview.dropped_bundles) || [];
  return (mode === "replace" && lastRemoved.length > 0) || lastDroppedBundles.length > 0;
}

export async function runImport(dryRun, { forceConfirmReplace = false } = {}) {
  const out = $("import-result");
  const errBox = $("import-error-list");
  errBox.classList.add("hidden");
  errBox.textContent = "";

  const parsed = validateImportJsonLive();
  if (!parsed) return;

  const mode = $("import-mode").value;
  const confirmChecked = forceConfirmReplace || $("import-confirm-replace").checked;
  if (!dryRun && !confirmChecked && importRequiresConfirmation(mode)) {
    $("import-replace-guard").classList.remove("hidden");
    $("import-confirm-replace").focus();
    return;
  }

  const body = { config: parsed, mode, dry_run: dryRun };
  if (!dryRun && confirmChecked) body.confirm_replace = true;

  const res = await apiFetch("/api/servers/import", { method: "POST", body });
  if (res.ok && res.data) {
    await handleImportSuccess(res.data, dryRun, out);
  } else if (res.status === 409 && res.data && res.data.error === "confirmation_required") {
    renderImportDiffPreview(Object.assign({ dry_run: true }, res.data));
    $("import-replace-guard").classList.remove("hidden");
    $("import-confirm-replace").focus();
  } else {
    handleImportError(res, out, errBox);
  }
}


export function initImportListeners() {
  const importInput = $("import-json-input");
  if (importInput) {
    importInput.addEventListener("input", scheduleImportPreview);
  }
  const importMode = $("import-mode");
  if (importMode) {
    importMode.addEventListener("change", () => {
      $("import-confirm-replace").checked = false;
      $("btn-import-confirm-apply").disabled = true;
      scheduleImportPreview();
    });
  }
  const confirmCb = $("import-confirm-replace");
  if (confirmCb) {
    confirmCb.addEventListener("change", () => {
      $("btn-import-confirm-apply").disabled = !confirmCb.checked;
    });
  }
  const confirmApplyBtn = $("btn-import-confirm-apply");
  if (confirmApplyBtn) {
    confirmApplyBtn.addEventListener("click", () => runImport(false, { forceConfirmReplace: true }));
  }
}
