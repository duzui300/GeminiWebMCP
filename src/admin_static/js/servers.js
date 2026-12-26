import { state, $, MASKED_PLACEHOLDER } from "./state.js";
import { apiFetch, showToast, armOrConfirmAction } from "./api.js";
import { loadOverview, updateSetupReadinessBanner } from "./overview.js";
import {
  renderGeminiConnectPanel,
  renderBundlesList,
  openConnectDrawer,
  showGeminiConflictWarning,
  copyTextWithToast,
  setServersReloadCallback,
  setReloadBannerCallback,
  setServerEditCallback,
} from "./connect.js";

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const HOST_ALIAS_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_IDS = new Set([
  ".", "..", ".well-known", "well-known", "healthz", "oauth", "mcp",
  "approve", "register", "authorize", "token", "admin", "metrics", "status",
]);

let importDebounceTimer = null;
let preflightDebounceTimer = null;

setServersReloadCallback(loadServers);
setReloadBannerCallback(showReloadBanner);
setServerEditCallback((srv) => {
  populateServerForm(srv);
  const aliasInput = $("srv-host-alias");
  if (aliasInput) {
    aliasInput.focus();
    aliasInput.scrollIntoView({ behavior: "smooth", block: "center" });
  }
});

export async function loadServers() {
  const res = await apiFetch("/api/servers");
  if (!res.ok || !res.data) return;
  state.serversData = res.data;
  renderServersList(res.data);
  renderGeminiConnectPanel(res.data);
  renderBundlesList(res.data);
  updateSetupReadinessBanner();
}

export function renderServersList(data) {
  const list = $("servers-list");
  list.textContent = "";
  const servers = data.servers || [];
  if (servers.length === 0) {
    const div = document.createElement("div");
    div.className = "empty-cell mono";
    div.textContent = "No MCP servers configured.";
    list.appendChild(div);
    return;
  }
  const enabledCount = data.enabled_count !== undefined
    ? data.enabled_count
    : servers.filter((s) => s.enabled !== false).length;

  servers.forEach((srv) => {
    const item = document.createElement("div");
    item.className = "server-item";

    const info = document.createElement("div");
    const title = document.createElement("div");
    title.className = "server-item-title mono";
    title.textContent = srv.endpoint_path;

    if (srv.is_default) {
      const tag = document.createElement("span");
      tag.className = "badge-tag";
      tag.textContent = "DEFAULT";
      title.appendChild(tag);
    }
    if (!srv.enabled) {
      const tag = document.createElement("span");
      tag.className = "state-pill is-error";
      tag.textContent = "DISABLED";
      title.appendChild(tag);
    }
    if (srv.host_alias) {
      const tag = document.createElement("span");
      tag.className = "state-pill";
      tag.textContent = `ALIAS:${srv.host_alias}`;
      title.appendChild(tag);
    }
    if (srv.session_isolation === "exclusive" || srv.isolation === "exclusive") {
      const tag = document.createElement("span");
      tag.className = "state-pill is-busy";
      tag.textContent = "EXCLUSIVE";
      title.appendChild(tag);
    }

    const sub = document.createElement("div");
    sub.className = "server-item-sub mono";
    const envCount = (srv.env_keys || []).length;
    const parts = [
      `${srv.command} ${(srv.args || []).join(" ")}`.trim(),
      `pool=${srv.pool_size}`,
      `env_keys=${envCount}`,
    ];
    if (srv.tool_prefix) parts.push(`prefix=${srv.tool_prefix}`);
    if ((srv.include_tools || []).length) parts.push(`allow=${srv.include_tools.length}`);
    if ((srv.exclude_tools || []).length) parts.push(`deny=${srv.exclude_tools.length}`);
    sub.textContent = parts.join(" · ");
    info.appendChild(title);
    info.appendChild(sub);

    const actions = document.createElement("div");
    actions.className = "action-row";

    const connectBtn = document.createElement("button");
    connectBtn.type = "button";
    connectBtn.className = "btn btn-brass-outline-sm mono";
    connectBtn.textContent = "Connect";
    connectBtn.dataset.connectServer = srv.id;
    connectBtn.addEventListener("click", () => openConnectDrawer(srv.id, connectBtn));

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-outline-sm mono";
    copyBtn.textContent = "Copy URL";
    copyBtn.dataset.copyServer = srv.id;
    copyBtn.addEventListener("click", () => {
      const urlToCopy = srv.public_url || srv.local_url || srv.endpoint_path;
      copyTextWithToast(urlToCopy);
      if (enabledCount >= 2 && state.connectMode !== "subdomains") {
        showGeminiConflictWarning(srv.id);
      }
    });

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-outline-sm mono";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => populateServerForm(srv));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-eclipse-sm mono";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => deleteServer(srv.id, delBtn));

    actions.appendChild(connectBtn);
    actions.appendChild(copyBtn);
    actions.appendChild(editBtn);
    actions.appendChild(delBtn);

    item.appendChild(info);
    item.appendChild(actions);
    list.appendChild(item);
  });
}

// ---------------------------------------------------------------------------
// Server Form Inline Validation & Preflight Warnings
// ---------------------------------------------------------------------------

const FIELD_MAP = {
  id: { input: "srv-id", err: "err-srv-id" },
  command: { input: "srv-command", err: "err-srv-command", warn: "warn-srv-command" },
  args: { input: "srv-args", err: "err-srv-args" },
  cwd: { input: "srv-cwd", err: "err-srv-cwd", warn: "warn-srv-cwd" },
  description: { input: "srv-description", err: "err-srv-description" },
  pool_size: { input: "srv-pool-size", err: "err-srv-pool-size" },
  "pool.pool_size": { input: "srv-pool-size", err: "err-srv-pool-size" },
  idle_ttl: { input: "srv-idle-ttl", err: "err-srv-idle-ttl" },
  "pool.idle_ttl": { input: "srv-idle-ttl", err: "err-srv-idle-ttl" },
  host_alias: { input: "srv-host-alias", err: "err-srv-host-alias" },
  session_isolation: { input: "srv-session-isolation", err: "err-srv-session-isolation" },
  "pool.isolation": { input: "srv-session-isolation", err: "err-srv-session-isolation" },
  tool_prefix: { input: "srv-tool-prefix", err: "err-srv-tool-prefix" },
  "tools.prefix": { input: "srv-tool-prefix", err: "err-srv-tool-prefix" },
  include_tools: { input: "srv-include-tools", err: "err-srv-include-tools" },
  "tools.allow": { input: "srv-include-tools", err: "err-srv-include-tools" },
  exclude_tools: { input: "srv-exclude-tools", err: "err-srv-exclude-tools" },
  "tools.deny": { input: "srv-exclude-tools", err: "err-srv-exclude-tools" },
  scopes: { input: "srv-scopes", err: "err-srv-scopes" },
  "auth.scopes": { input: "srv-scopes", err: "err-srv-scopes" },
};

function clearFieldErrors() {
  Object.values(FIELD_MAP).forEach(({ input, err }) => {
    const inp = $(input);
    const errEl = $(err);
    if (inp) {
      inp.classList.remove("is-invalid");
      inp.removeAttribute("aria-invalid");
    }
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
  });
  const summary = $("server-form-error-summary");
  if (summary) {
    summary.textContent = "";
    summary.classList.add("hidden");
  }
}

function clearPreflightWarnings() {
  ["warn-srv-command", "warn-srv-cwd", "warn-srv-env"].forEach((id) => {
    const el = $(id);
    if (el) {
      el.textContent = "";
      el.classList.add("hidden");
    }
  });
}

function setFieldError(field, message) {
  const entry = FIELD_MAP[field];
  if (!entry) return false;
  const inp = $(entry.input);
  const errEl = $(entry.err);
  if (inp) {
    inp.classList.add("is-invalid");
    inp.setAttribute("aria-invalid", "true");
  }
  if (errEl) {
    errEl.textContent = message;
    errEl.classList.remove("hidden");
  }
  return true;
}

function renderFormErrors(errors, fallbackDetail = "") {
  clearFieldErrors();
  const list = Array.isArray(errors) ? errors : [];
  const summaryLines = [];
  list.forEach((e) => {
    const msg = (e && e.message) ? String(e.message) : String(e);
    const field = e && e.field ? String(e.field) : "";
    setFieldError(field, msg);
    summaryLines.push(msg);
  });
  if (summaryLines.length === 0 && fallbackDetail) {
    summaryLines.push(fallbackDetail);
  }
  const summary = $("server-form-error-summary");
  if (summary && summaryLines.length > 0) {
    summary.textContent = "";
    summaryLines.forEach((line) => {
      const div = document.createElement("div");
      div.textContent = line;
      summary.appendChild(div);
    });
    summary.classList.remove("hidden");
  }
}

function renderPreflightWarnings(warnings) {
  clearPreflightWarnings();
  if (!Array.isArray(warnings) || warnings.length === 0) return;
  const envMsgs = [];
  warnings.forEach((w) => {
    if (!w || !w.field) return;
    if (w.field === "command") {
      const el = $("warn-srv-command");
      if (el) {
        el.textContent = w.message;
        el.classList.remove("hidden");
      }
    } else if (w.field === "cwd") {
      const el = $("warn-srv-cwd");
      if (el) {
        el.textContent = w.message;
        el.classList.remove("hidden");
      }
    } else if (w.field.startsWith("env.")) {
      envMsgs.push(w.message);
    }
  });
  if (envMsgs.length > 0) {
    const el = $("warn-srv-env");
    if (el) {
      el.textContent = envMsgs.join(" · ");
      el.classList.remove("hidden");
    }
  }
}

function collectServerFormPayload() {
  const id = $("srv-id").value.trim();
  const command = $("srv-command").value.trim();
  const args = $("srv-args").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const cwd = $("srv-cwd").value.trim() || null;
  const description = $("srv-description").value.trim();
  const rawPoolSize = $("srv-pool-size").value.trim();
  const rawIdleTtl = $("srv-idle-ttl").value.trim();
  const pool_size = rawPoolSize === "" ? 8 : Number(rawPoolSize);
  const idle_ttl = rawIdleTtl === "" ? 0 : Number(rawIdleTtl);
  const host_alias = $("srv-host-alias").value.trim() || null;
  const session_isolation = $("srv-session-isolation").value || "shared";
  const recycle_on_close = $("srv-recycle-on-close").checked;
  const tool_prefix = $("srv-tool-prefix").value.trim() || null;
  const include_tools = $("srv-include-tools").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const exclude_tools = $("srv-exclude-tools").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const rawScopes = $("srv-scopes") ? $("srv-scopes").value.trim() : "";
  const scopes = rawScopes ? rawScopes.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) : [];
  const enabled = $("srv-enabled").checked;
  const is_default = $("srv-default").checked;

  const env_entries = [];
  $("env-rows").querySelectorAll(".env-row").forEach((row) => {
    const k = row.querySelector(".env-key-input").value.trim();
    const v = row.querySelector(".env-val-input").value;
    if (!k) return;
    const origKey = (row.dataset.originalKey || "").trim();
    const keep = row.dataset.maskedExisting === "1" && v === MASKED_PLACEHOLDER;
    const entry = { key: k, value: v, keep };
    if (keep && origKey && origKey !== k) {
      entry.original_key = origKey;
    }
    env_entries.push(entry);
  });

  const payload = {
    id,
    command,
    args,
    cwd,
    description,
    pool_size,
    idle_ttl,
    host_alias,
    session_isolation,
    recycle_on_close,
    tool_prefix,
    include_tools,
    exclude_tools,
    enabled,
    is_default,
    env_entries,
    is_edit: Boolean(state.editingServerId),
  };
  if (scopes.length > 0) {
    payload.scopes = scopes;
  }
  return payload;
}

function validateServerFormClientSide(payload) {
  const errs = [];
  if (!state.editingServerId) {
    if (!payload.id) {
      errs.push({ field: "id", message: "Server ID is required" });
    } else if (RESERVED_IDS.has(payload.id.toLowerCase())) {
      errs.push({ field: "id", message: `'${payload.id}' is a reserved path segment` });
    } else if (!SLUG_RE.test(payload.id)) {
      errs.push({ field: "id", message: "Invalid slug: use lowercase letters, digits, hyphens, or underscores" });
    }
  }
  if (!payload.command) {
    errs.push({ field: "command", message: "Command is required" });
  }
  if (!Number.isInteger(payload.pool_size) || payload.pool_size < 1) {
    errs.push({ field: "pool_size", message: "Pool size must be an integer >= 1" });
  }
  if (!Number.isFinite(payload.idle_ttl) || payload.idle_ttl < 0) {
    errs.push({ field: "idle_ttl", message: "Idle TTL must be a number >= 0" });
  }
  if (payload.host_alias) {
    const low = payload.host_alias.toLowerCase();
    if (!HOST_ALIAS_RE.test(low)) {
      errs.push({ field: "host_alias", message: "Host alias must be a lowercase RFC 1123 DNS label" });
    } else if (RESERVED_IDS.has(low)) {
      errs.push({ field: "host_alias", message: `'${low}' is a reserved identifier` });
    }
  }
  return errs;
}

function scheduleServerPreflight() {
  if (preflightDebounceTimer) clearTimeout(preflightDebounceTimer);
  preflightDebounceTimer = setTimeout(async () => {
    const payload = collectServerFormPayload();
    if (!payload.command && !payload.cwd) {
      clearPreflightWarnings();
      return;
    }
    const res = await apiFetch("/api/servers/validate", { method: "POST", body: payload });
    if (res.ok && res.data) {
      renderPreflightWarnings(res.data.warnings || []);
    }
  }, 350);
}

export function addEnvRow(key = "", value = "", isMaskedExisting = false) {
  const container = $("env-rows");
  const row = document.createElement("div");
  row.className = "env-row";
  row.dataset.maskedExisting = isMaskedExisting ? "1" : "0";
  row.dataset.originalKey = isMaskedExisting ? String(key || "") : "";

  const kInput = document.createElement("input");
  kInput.type = "text";
  kInput.className = "input-field mono env-key-input";
  kInput.placeholder = "ENV_KEY";
  kInput.value = key;
  kInput.addEventListener("input", scheduleServerPreflight);

  const vInput = document.createElement("input");
  vInput.type = "text";
  vInput.className = "input-field mono env-val-input";
  vInput.placeholder = isMaskedExisting ? "Unchanged (masked)" : "value";
  vInput.value = isMaskedExisting ? MASKED_PLACEHOLDER : value;
  vInput.addEventListener("input", () => {
    if (vInput.value !== MASKED_PLACEHOLDER) {
      row.dataset.maskedExisting = "0";
    }
    scheduleServerPreflight();
  });

  const rmBtn = document.createElement("button");
  rmBtn.type = "button";
  rmBtn.className = "btn btn-eclipse-sm mono";
  rmBtn.textContent = "Remove";
  rmBtn.addEventListener("click", () => {
    row.remove();
    scheduleServerPreflight();
  });

  row.appendChild(kInput);
  row.appendChild(vInput);
  row.appendChild(rmBtn);
  container.appendChild(row);
}

export function populateServerForm(srv) {
  clearFieldErrors();
  clearPreflightWarnings();
  state.editingServerId = srv.id;
  $("server-form-title").textContent = `EDIT SERVER: /mcp/${srv.id}`;
  $("server-form-mode-badge").textContent = "EDIT";
  $("srv-id").value = srv.id;
  $("srv-id").disabled = true;
  $("srv-command").value = srv.command || "";
  $("srv-args").value = (srv.args || []).join("\n");
  $("srv-cwd").value = srv.cwd || "";
  $("srv-description").value = srv.description || "";
  $("srv-pool-size").value = String(srv.pool_size || 8);
  $("srv-idle-ttl").value = String(srv.idle_ttl !== undefined ? srv.idle_ttl : 300);
  $("srv-host-alias").value = srv.host_alias || "";
  $("srv-session-isolation").value = srv.session_isolation || srv.isolation || "shared";
  $("srv-recycle-on-close").checked = Boolean(srv.recycle_on_close);
  $("srv-tool-prefix").value = srv.tool_prefix || "";
  $("srv-include-tools").value = (srv.include_tools || []).join("\n");
  $("srv-exclude-tools").value = (srv.exclude_tools || []).join("\n");
  if ($("srv-scopes")) {
    $("srv-scopes").value = Array.isArray(srv.scopes) ? srv.scopes.join(", ") : "";
  }
  $("srv-enabled").checked = srv.enabled !== false;
  $("srv-default").checked = Boolean(srv.is_default);

  $("env-rows").textContent = "";
  (srv.env_masked || []).forEach((e) => addEnvRow(e.key, MASKED_PLACEHOLDER, true));
  scheduleServerPreflight();
}

export function resetServerForm() {
  clearFieldErrors();
  clearPreflightWarnings();
  state.editingServerId = null;
  $("server-form-title").textContent = "ADD NEW MCP SERVER";
  $("server-form-mode-badge").textContent = "CREATE";
  $("srv-id").disabled = false;
  $("srv-id").value = "";
  $("srv-command").value = "";
  $("srv-args").value = "";
  $("srv-cwd").value = "";
  $("srv-description").value = "";
  $("srv-pool-size").value = "8";
  $("srv-idle-ttl").value = "300";
  $("srv-host-alias").value = "";
  $("srv-session-isolation").value = "shared";
  $("srv-recycle-on-close").checked = false;
  $("srv-tool-prefix").value = "";
  $("srv-include-tools").value = "";
  $("srv-exclude-tools").value = "";
  if ($("srv-scopes")) $("srv-scopes").value = "";
  $("srv-enabled").checked = true;
  $("srv-default").checked = false;
  $("env-rows").textContent = "";
}

export function showReloadBanner(reloadInfo, prefix) {
  const banner = $("servers-reload-banner");
  if (!reloadInfo) {
    banner.classList.add("hidden");
    return;
  }
  banner.classList.remove("hidden");
  if (reloadInfo.reloaded) {
    banner.classList.remove("is-error");
    banner.textContent = `${prefix} — Bridge hot-reloaded (${(reloadInfo.servers || []).length} servers, default=${reloadInfo.default_server || "—"}).`;
  } else {
    banner.classList.add("is-error");
    banner.textContent = `${prefix} — Saved to disk, but Bridge reload failed: ${reloadInfo.error || "bridge offline"}.`;
  }
}

export async function saveServerForm(evt) {
  evt.preventDefault();
  const payload = collectServerFormPayload();
  const clientErrs = validateServerFormClientSide(payload);
  if (clientErrs.length > 0) {
    renderFormErrors(clientErrs);
    return;
  }

  clearFieldErrors();
  const isEdit = Boolean(state.editingServerId);
  const url = isEdit ? `/api/servers/${encodeURIComponent(state.editingServerId)}` : "/api/servers";
  const method = isEdit ? "PUT" : "POST";

  const res = await apiFetch(url, { method, body: payload });
  if (res.ok && res.data) {
    renderPreflightWarnings(res.data.warnings || []);
    showReloadBanner(res.data.reload, isEdit ? `Updated /mcp/${payload.id}` : `Created /mcp/${payload.id}`);
    showToast(isEdit ? `Server ${payload.id} saved` : `Server ${payload.id} created`);
    if (!isEdit && res.data.server) {
      populateServerForm(res.data.server);
    }
    await Promise.all([loadServers(), loadOverview()]);
  } else {
    const errs = (res.data && Array.isArray(res.data.errors)) ? res.data.errors : [];
    const fallback = (res.data && (res.data.detail || res.data.error)) || "Failed to save server";
    renderFormErrors(errs, fallback);
  }
}

export async function deleteServer(id, buttonEl = null) {
  const execute = async () => {
    const res = await apiFetch(`/api/servers/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok && res.data) {
      showReloadBanner(res.data.reload, `Deleted /mcp/${id}`);
      showToast(`Deleted /mcp/${id}`);
      if (state.editingServerId === id) resetServerForm();
      await Promise.all([loadServers(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Delete failed", true);
    }
  };
  if (buttonEl) {
    await armOrConfirmAction(buttonEl, {
      confirmLabel: "Confirm Delete?",
      busyLabel: "Deleting...",
      announceText: `Confirm deleting server ${id}. Click again to confirm or press Escape to cancel.`,
      onConfirm: execute,
    });
  } else {
    await execute();
  }
}

// ---------------------------------------------------------------------------
// Split-Pane Import: Live JSON Validation, Preflight Diff & Replace Guard
// ---------------------------------------------------------------------------

function resetImportDiffPanel(message = "Enter valid mcpServers JSON or click Preview (Dry-Run) to inspect changes.") {
  state.importLastPreview = null;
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

function renderImportDiffPreview(d) {
  state.importLastPreview = d;
  $("import-error-list").classList.add("hidden");
  $("import-error-list").textContent = "";

  const added = d.added || [];
  const overwritten = d.overwritten || [];
  const removed = d.removed || [];
  const unchanged = d.unchanged || [];
  const droppedBundles = d.dropped_bundles || [];
  const renamed = d.renamed_ids || {};
  const warnings = d.warnings || [];

  $("import-diff-summary").textContent = `+${added.length} / ~${overwritten.length} / -${removed.length}`;
  const badge = $("import-dryrun-badge");
  if (badge) badge.textContent = d.dry_run ? "DRY-RUN ACTIVE" : "IMPORTED";

  // 1. Renamed IDs
  const renamedEntries = Object.entries(renamed);
  const renamedSec = $("import-renamed-section");
  const renamedList = $("import-renamed-list");
  renamedList.textContent = "";
  if (renamedEntries.length > 0) {
    renamedEntries.forEach(([rawKey, slug]) => {
      const div = document.createElement("div");
      div.className = "import-renamed-item";
      div.textContent = `${rawKey} -> ${slug}`;
      renamedList.appendChild(div);
    });
    renamedSec.classList.remove("hidden");
  } else {
    renamedSec.classList.add("hidden");
  }

  // 2. Grouped Diff Rows
  const rowsWrap = $("import-diff-rows");
  rowsWrap.textContent = "";
  const appendRow = (cls, label, badgeText) => {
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
  };

  if (added.length > 0) {
    appendRow("is-added", `ADDED (${added.length}): ${added.join(", ")}`, `+${added.length}`);
  }
  if (overwritten.length > 0) {
    const owDesc = overwritten.map((item) => {
      if (typeof item === "string") return item;
      const fields = (item.changed_fields || []).join(", ");
      return fields ? `${item.id} (${fields})` : item.id;
    }).join(", ");
    appendRow("is-overwritten", `OVERWRITTEN (${overwritten.length}): ${owDesc}`, `~${overwritten.length}`);
  }
  if (unchanged.length > 0) {
    appendRow("is-overwritten", `UNCHANGED (${unchanged.length}): ${unchanged.join(", ")}`, `=${unchanged.length}`);
  }
  if (removed.length > 0) {
    appendRow("is-removed", `REMOVED (${removed.length}): ${removed.join(", ")}`, `-${removed.length}`);
  }
  if (droppedBundles.length > 0) {
    const dbDesc = droppedBundles
      .map((b) => (typeof b === "string" ? b : `${b.id}${b.reason ? ` (${b.reason})` : ""}`))
      .join(", ");
    appendRow("is-removed", `DROPPED BUNDLES (${droppedBundles.length}): ${dbDesc}`, `-${droppedBundles.length} BUNDLE${droppedBundles.length === 1 ? "" : "S"}`);
  }
  if (rowsWrap.children.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-cell";
    empty.textContent = "No changes detected.";
    rowsWrap.appendChild(empty);
  }

  // 3. Preflight Warnings
  const warnSec = $("import-warnings-section");
  const warnList = $("import-warnings-list");
  warnList.textContent = "";
  if (warnings.length > 0) {
    warnings.forEach((w) => {
      const li = document.createElement("li");
      li.className = "import-warning-item";
      li.textContent = typeof w === "string" ? w : (w.message || "");
      warnList.appendChild(li);
    });
    warnSec.classList.remove("hidden");
  } else {
    warnSec.classList.add("hidden");
  }

  // 4. Inline Eclipse-Red Confirmation Guard (replace removals or dropped virtual bundles)
  const guard = $("import-replace-guard");
  const mode = $("import-mode").value;
  const needsReplaceConfirm = mode === "replace" && removed.length > 0;
  const needsBundleConfirm = droppedBundles.length > 0;
  if (needsReplaceConfirm || needsBundleConfirm) {
    const parts = [];
    if (needsReplaceConfirm) {
      parts.push(`removing ${removed.length} existing server${removed.length === 1 ? "" : "s"} (${removed.join(", ")})`);
    }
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

  const srvObj = parsed && typeof parsed === "object" && parsed.mcpServers && typeof parsed.mcpServers === "object"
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

export async function runImport(dryRun, { forceConfirmReplace = false } = {}) {
  const out = $("import-result");
  const errBox = $("import-error-list");
  errBox.classList.add("hidden");
  errBox.textContent = "";

  const parsed = validateImportJsonLive();
  if (!parsed) return;

  const mode = $("import-mode").value;
  const confirmChecked = forceConfirmReplace || $("import-confirm-replace").checked;
  const lastRemoved = (state.importLastPreview && state.importLastPreview.removed) || [];
  const lastDroppedBundles = (state.importLastPreview && state.importLastPreview.dropped_bundles) || [];
  const needsConfirm = (mode === "replace" && lastRemoved.length > 0) || lastDroppedBundles.length > 0;

  // If applying with known removals or dropped bundles and operator hasn't confirmed yet, reveal guard first
  if (!dryRun && !confirmChecked && needsConfirm) {
    $("import-replace-guard").classList.remove("hidden");
    $("import-confirm-replace").focus();
    return;
  }

  const body = {
    config: parsed,
    mode,
    dry_run: dryRun,
  };
  if (!dryRun && confirmChecked) {
    body.confirm_replace = true;
  }

  const res = await apiFetch("/api/servers/import", { method: "POST", body });
  if (res.ok && res.data) {
    const d = res.data;
    renderImportDiffPreview(d);
    out.classList.remove("hidden");
    out.textContent = `${dryRun ? "[DRY-RUN]" : "[IMPORTED]"} ${d.imported_ids.length} server(s). Default: ${d.default_server}.`;
    if (!dryRun) {
      $("import-confirm-replace").checked = false;
      $("btn-import-confirm-apply").disabled = true;
      showReloadBanner(d.reload, `Imported ${d.imported_ids.length} server(s)`);
      showToast(`Imported ${d.imported_ids.length} server(s)`);
      await Promise.all([loadServers(), loadOverview()]);
    }
  } else if (res.status === 409 && res.data && res.data.error === "confirmation_required") {
    renderImportDiffPreview(Object.assign({ dry_run: true }, res.data));
    $("import-replace-guard").classList.remove("hidden");
    $("import-confirm-replace").focus();
  } else {
    const errs = (res.data && Array.isArray(res.data.errors)) ? res.data.errors : [];
    errBox.textContent = "";
    if (errs.length > 0) {
      errs.forEach((e) => {
        const div = document.createElement("div");
        div.textContent = e.message || String(e);
        errBox.appendChild(div);
      });
    } else {
      errBox.textContent = (res.data && (res.data.detail || res.data.error)) || "Import failed";
    }
    errBox.classList.remove("hidden");
  }
}

export async function reloadBridgeManual() {
  const res = await apiFetch("/api/servers/reload", { method: "POST", body: {} });
  showReloadBanner(res.data || { reloaded: false, error: `HTTP ${res.status}` }, "Manual Reload");
  await loadOverview();
}

export function initServersListeners() {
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

  // Live form validation listeners
  const idInput = $("srv-id");
  if (idInput) {
    idInput.addEventListener("input", () => {
      const val = idInput.value.trim();
      const errEl = $("err-srv-id");
      if (!val) {
        idInput.classList.remove("is-invalid");
        errEl.classList.add("hidden");
        return;
      }
      if (RESERVED_IDS.has(val.toLowerCase())) {
        setFieldError("id", `'${val}' is a reserved path segment`);
      } else if (!SLUG_RE.test(val)) {
        setFieldError("id", "Invalid slug: use lowercase letters, digits, hyphens, or underscores");
      } else {
        idInput.classList.remove("is-invalid");
        idInput.removeAttribute("aria-invalid");
        errEl.textContent = "";
        errEl.classList.add("hidden");
      }
    });
  }

  const cmdInput = $("srv-command");
  if (cmdInput) {
    cmdInput.addEventListener("input", () => {
      if (cmdInput.value.trim()) {
        cmdInput.classList.remove("is-invalid");
        $("err-srv-command").classList.add("hidden");
      }
      scheduleServerPreflight();
    });
  }

  const cwdInput = $("srv-cwd");
  if (cwdInput) {
    cwdInput.addEventListener("input", scheduleServerPreflight);
  }

  const aliasInput = $("srv-host-alias");
  if (aliasInput) {
    aliasInput.addEventListener("input", () => {
      const val = aliasInput.value.trim().toLowerCase();
      const errEl = $("err-srv-host-alias");
      if (!val) {
        aliasInput.classList.remove("is-invalid");
        errEl.classList.add("hidden");
        return;
      }
      if (!HOST_ALIAS_RE.test(val) || RESERVED_IDS.has(val)) {
        setFieldError("host_alias", "Must be a lowercase RFC 1123 DNS label (not reserved)");
      } else {
        aliasInput.classList.remove("is-invalid");
        errEl.classList.add("hidden");
      }
    });
  }
}
