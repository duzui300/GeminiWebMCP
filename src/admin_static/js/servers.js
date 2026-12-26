import { state, $, MASKED_PLACEHOLDER, setState } from "./state.js";
import { apiFetch, showToast, armOrConfirmAction } from "./api.js";
import { copyTextWithToast } from "./dom_utils.js";
import { loadOverview, updateSetupReadinessBanner } from "./overview.js";
import {
  renderGeminiConnectPanel,
  renderBundlesList,
  openConnectDrawer,
  showGeminiConflictWarning,
  setServersReloadCallback,
  setReloadBannerCallback,
  setServerEditCallback,
} from "./connect.js";
import {
  SLUG_RE,
  HOST_ALIAS_RE,
  RESERVED_IDS,
  clearFieldErrors,
  clearPreflightWarnings,
  setFieldError,
  renderFormErrors,
  renderPreflightWarnings,
  collectServerFormPayload,
  validateServerFormClientSide,
  scheduleServerPreflight,
} from "./servers_form.js";
import {
  scheduleImportPreview,
  runImport,
  initImportListeners,
} from "./servers_import.js";

export { scheduleImportPreview, runImport };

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
  setState("serversData", res.data);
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
  setState("editingServerId", srv.id);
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
  setState("editingServerId", null);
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


export async function reloadBridgeManual() {
  const res = await apiFetch("/api/servers/reload", { method: "POST", body: {} });
  showReloadBanner(res.data || { reloaded: false, error: `HTTP ${res.status}` }, "Manual Reload");
  await loadOverview();
}

export function initServersListeners() {

export function initServersListeners() {
  initImportListeners();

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
