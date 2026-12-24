import { state, $, MASKED_PLACEHOLDER } from "./state.js";
import { apiFetch, showToast, armOrConfirmAction } from "./api.js";
import { loadOverview } from "./overview.js";

export async function loadServers() {
  const res = await apiFetch("/api/servers");
  if (!res.ok || !res.data) return;
  state.serversData = res.data;
  renderServersList(res.data);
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

    const sub = document.createElement("div");
    sub.className = "server-item-sub mono";
    const envCount = (srv.env_keys || []).length;
    sub.textContent = `${srv.command} ${(srv.args || []).join(" ")} · pool=${srv.pool_size} · env_keys=${envCount}`;
    info.appendChild(title);
    info.appendChild(sub);

    const actions = document.createElement("div");
    actions.className = "action-row";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-outline-sm mono";
    copyBtn.textContent = "Copy URL";
    copyBtn.addEventListener("click", () => {
      const urlToCopy = srv.public_url || srv.local_url || srv.endpoint_path;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(urlToCopy).then(
          () => showToast(`Copied ${urlToCopy}`),
          () => showToast(urlToCopy)
        );
      } else {
        showToast(urlToCopy);
      }
    });

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-brass-outline-sm mono";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => populateServerForm(srv));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-eclipse-sm mono";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => deleteServer(srv.id, delBtn));

    actions.appendChild(copyBtn);
    actions.appendChild(editBtn);
    actions.appendChild(delBtn);

    item.appendChild(info);
    item.appendChild(actions);
    list.appendChild(item);
  });
}

export function addEnvRow(key = "", value = "", isMaskedExisting = false) {
  const container = $("env-rows");
  const row = document.createElement("div");
  row.className = "env-row";
  row.dataset.maskedExisting = isMaskedExisting ? "1" : "0";

  const kInput = document.createElement("input");
  kInput.type = "text";
  kInput.className = "input-field mono env-key-input";
  kInput.placeholder = "ENV_KEY";
  kInput.value = key;

  const vInput = document.createElement("input");
  vInput.type = "text";
  vInput.className = "input-field mono env-val-input";
  vInput.placeholder = isMaskedExisting ? "Unchanged (masked)" : "value";
  vInput.value = isMaskedExisting ? MASKED_PLACEHOLDER : value;
  vInput.addEventListener("input", () => {
    if (vInput.value !== MASKED_PLACEHOLDER) {
      row.dataset.maskedExisting = "0";
    }
  });

  const rmBtn = document.createElement("button");
  rmBtn.type = "button";
  rmBtn.className = "btn btn-eclipse-sm mono";
  rmBtn.textContent = "Remove";
  rmBtn.addEventListener("click", () => row.remove());

  row.appendChild(kInput);
  row.appendChild(vInput);
  row.appendChild(rmBtn);
  container.appendChild(row);
}

export function populateServerForm(srv) {
  state.editingServerId = srv.id;
  $("server-form-title").textContent = `EDIT SERVER: /mcp/${srv.id}`;
  $("server-form-mode-badge").textContent = "EDIT";
  $("srv-id").value = srv.id;
  $("srv-id").disabled = true;
  $("srv-command").value = srv.command || "";
  $("srv-args").value = (srv.args || []).join("\n");
  $("srv-cwd").value = srv.cwd || "";
  $("srv-description").value = srv.description || "";
  $("srv-pool-size").value = String(srv.pool_size || 4);
  $("srv-idle-ttl").value = String(srv.idle_ttl !== undefined ? srv.idle_ttl : 300);
  $("srv-enabled").checked = srv.enabled !== false;
  $("srv-default").checked = Boolean(srv.is_default);

  $("env-rows").textContent = "";
  (srv.env_masked || []).forEach((e) => addEnvRow(e.key, MASKED_PLACEHOLDER, true));
}

export function resetServerForm() {
  state.editingServerId = null;
  $("server-form-title").textContent = "ADD NEW MCP SERVER";
  $("server-form-mode-badge").textContent = "CREATE";
  $("srv-id").disabled = false;
  $("srv-id").value = "";
  $("srv-command").value = "";
  $("srv-args").value = "";
  $("srv-cwd").value = "";
  $("srv-description").value = "";
  $("srv-pool-size").value = "4";
  $("srv-idle-ttl").value = "300";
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
  const id = $("srv-id").value.trim();
  const command = $("srv-command").value.trim();
  const args = $("srv-args").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const cwd = $("srv-cwd").value.trim() || null;
  const description = $("srv-description").value.trim();
  const pool_size = parseInt($("srv-pool-size").value, 10) || 4;
  const idle_ttl = parseFloat($("srv-idle-ttl").value) || 0;
  const enabled = $("srv-enabled").checked;
  const is_default = $("srv-default").checked;

  const env_entries = [];
  $("env-rows").querySelectorAll(".env-row").forEach((row) => {
    const k = row.querySelector(".env-key-input").value.trim();
    const v = row.querySelector(".env-val-input").value;
    if (!k) return;
    const keep = row.dataset.maskedExisting === "1" && v === MASKED_PLACEHOLDER;
    env_entries.push({ key: k, value: v, keep });
  });

  const payload = { id, command, args, cwd, description, pool_size, idle_ttl, enabled, is_default, env_entries };
  const isEdit = Boolean(state.editingServerId);
  const url = isEdit ? `/api/servers/${encodeURIComponent(state.editingServerId)}` : "/api/servers";
  const method = isEdit ? "PUT" : "POST";

  const res = await apiFetch(url, { method, body: payload });
  if (res.ok && res.data) {
    showReloadBanner(res.data.reload, isEdit ? `Updated /mcp/${id}` : `Created /mcp/${id}`);
    showToast(isEdit ? `Server ${id} saved` : `Server ${id} created`);
    await Promise.all([loadServers(), loadOverview()]);
  } else {
    showToast((res.data && (res.data.detail || res.data.error)) || "Failed to save server", true);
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

export async function runImport(dryRun) {
  const out = $("import-result");
  out.classList.remove("hidden");
  let parsed;
  try {
    parsed = JSON.parse($("import-json-input").value);
  } catch (e) {
    out.textContent = `Invalid JSON: ${e.message}`;
    return;
  }
  const res = await apiFetch("/api/servers/import", {
    method: "POST",
    body: {
      config: parsed,
      mode: $("import-mode").value,
      dry_run: dryRun,
    },
  });
  if (res.ok && res.data) {
    const d = res.data;
    const conflicts = (d.conflicts || []).length ? ` Conflicts (will overwrite): ${d.conflicts.join(", ")}.` : "";
    out.textContent = `${dryRun ? "[DRY-RUN]" : "[IMPORTED]"} ${d.imported_ids.length} server(s): ${d.imported_ids.join(", ")}. Default: ${d.default_server}.${conflicts}`;
    if (!dryRun) {
      showReloadBanner(d.reload, `Imported ${d.imported_ids.length} server(s)`);
      await Promise.all([loadServers(), loadOverview()]);
    }
  } else {
    out.textContent = `Error: ${(res.data && (res.data.detail || res.data.error)) || "Import failed"}`;
  }
}

export async function reloadBridgeManual() {
  const res = await apiFetch("/api/servers/reload", { method: "POST", body: {} });
  showReloadBanner(res.data || { reloaded: false, error: `HTTP ${res.status}` }, "Manual Reload");
  await loadOverview();
}
