import { state, $, setState } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { showToast, armOrConfirmAction } from "./ui_helpers.js";
import { copyTextWithToast, getPrimaryEndpointUrl } from "./dom_utils.js";
import { loadOverview } from "./overview.js";
import {
  openConnectDrawer,
} from "./connect_drawer.js";

let bundleToolsDraft = {};
let serversReloadCallback = null;
let reloadBannerCallback = null;

export function setServersReloadCallback(fn) {
  serversReloadCallback = typeof fn === "function" ? fn : null;
}

export function setReloadBannerCallback(fn) {
  reloadBannerCallback = typeof fn === "function" ? fn : null;
}

export async function invokeServersReloadCallback() {
  if (serversReloadCallback) {
    await serversReloadCallback();
  }
}

export function hasReloadBannerCallback() {
  return Boolean(reloadBannerCallback);
}

export function invokeReloadBannerCallback(reloadInfo, prefix) {
  if (typeof reloadBannerCallback === "function") {
    reloadBannerCallback(reloadInfo, prefix);
  }
}

// ---------------------------------------------------------------------------
// Virtual Bundles Editor
// ---------------------------------------------------------------------------

function snapshotBundleToolsInputs() {
  const editor = $("bundle-tools-editor");
  if (!editor) return;
  editor.querySelectorAll(".bundle-tool-row").forEach((row) => {
    const sid = row.dataset.memberId;
    if (!sid) return;
    const prefixEl = row.querySelector(".bundle-tool-prefix");
    const allowEl = row.querySelector(".bundle-tool-allow");
    const denyEl = row.querySelector(".bundle-tool-deny");
    const prefix = prefixEl ? prefixEl.value.trim() : "";
    const allow = allowEl
      ? allowEl.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
      : [];
    const deny = denyEl
      ? denyEl.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
      : [];
    bundleToolsDraft[sid] = { prefix, allow, deny };
  });
}

function renderBundleToolsEditor(selectedIds = []) {
  const editor = $("bundle-tools-editor");
  if (!editor) return;
  editor.textContent = "";
  if (!selectedIds || selectedIds.length === 0) {
    const empty = document.createElement("div");
    empty.className = "help-text mono";
    empty.textContent = "Select one or more member servers above to configure per-member tool prefix/allow/deny filters.";
    editor.appendChild(empty);
    return;
  }
  selectedIds.forEach((sid) => {
    const cfg = bundleToolsDraft[sid] || {};
    const row = document.createElement("div");
    row.className = "bundle-tool-row";
    row.dataset.memberId = sid;

    const head = document.createElement("div");
    head.className = "bundle-tool-member-label mono text-brass";
    head.textContent = sid;

    const fields = document.createElement("div");
    fields.className = "bundle-tool-fields";

    const prefixInp = document.createElement("input");
    prefixInp.type = "text";
    prefixInp.className = "input-field mono bundle-tool-prefix";
    prefixInp.placeholder = "prefix (e.g. gh_)";
    prefixInp.setAttribute("aria-label", `Tool prefix for ${sid}`);
    prefixInp.value = cfg.prefix || "";

    const allowInp = document.createElement("input");
    allowInp.type = "text";
    allowInp.className = "input-field mono bundle-tool-allow";
    allowInp.placeholder = "allow globs (comma-separated)";
    allowInp.setAttribute("aria-label", `Allow tool globs for ${sid}`);
    allowInp.value = Array.isArray(cfg.allow) ? cfg.allow.join(", ") : "";

    const denyInp = document.createElement("input");
    denyInp.type = "text";
    denyInp.className = "input-field mono bundle-tool-deny";
    denyInp.placeholder = "deny globs (comma-separated)";
    denyInp.setAttribute("aria-label", `Deny tool globs for ${sid}`);
    denyInp.value = Array.isArray(cfg.deny) ? cfg.deny.join(", ") : "";

    fields.appendChild(prefixInp);
    fields.appendChild(allowInp);
    fields.appendChild(denyInp);
    row.appendChild(head);
    row.appendChild(fields);
    editor.appendChild(row);
  });
}

export function renderBundleMemberCheckboxes(servers, selectedIds = []) {
  const container = $("bundle-members-list");
  if (!container) return;
  container.textContent = "";
  const selectedSet = new Set(selectedIds);
  if (!servers || servers.length === 0) {
    const span = document.createElement("span");
    span.className = "text-muted";
    span.textContent = "No registered servers available.";
    container.appendChild(span);
    renderBundleToolsEditor([]);
    return;
  }
  servers.forEach((srv) => {
    const lbl = document.createElement("label");
    lbl.className = "check-label";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.className = "bundle-member-checkbox";
    cb.value = srv.id;
    cb.checked = selectedSet.has(srv.id);
    cb.addEventListener("change", () => {
      snapshotBundleToolsInputs();
      const checkedNow = Array.from(document.querySelectorAll(".bundle-member-checkbox:checked")).map((el) => el.value);
      renderBundleToolsEditor(checkedNow);
    });
    const txt = document.createElement("span");
    txt.textContent = srv.id + (srv.enabled === false ? " (disabled)" : "");
    lbl.appendChild(cb);
    lbl.appendChild(txt);
    container.appendChild(lbl);
  });
  renderBundleToolsEditor(selectedIds);
}

export function renderBundlesList(data = state.serversData) {
  const list = $("bundles-list");
  if (!list || !data) return;
  list.textContent = "";
  const bundles = data.bundles || [];
  if (bundles.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-cell mono";
    empty.textContent = "No virtual bundles configured.";
    list.appendChild(empty);
  } else {
    bundles.forEach((bundle) => {
      const item = document.createElement("div");
      item.className = "bundle-item";

      const info = document.createElement("div");
      const title = document.createElement("div");
      title.className = "server-item-title mono";
      title.textContent = bundle.endpoint_path;

      const tag = document.createElement("span");
      tag.className = "badge-tag";
      tag.textContent = `${(bundle.servers || []).length} SERVERS`;
      title.appendChild(tag);

      if (bundle.host_alias) {
        const aliasTag = document.createElement("span");
        aliasTag.className = "state-pill";
        aliasTag.textContent = `ALIAS:${bundle.host_alias}`;
        title.appendChild(aliasTag);
      }

      if (bundle.has_enabled_member === false) {
        const disabledTag = document.createElement("span");
        disabledTag.className = "state-pill is-error";
        disabledTag.textContent = "DISABLED";
        title.appendChild(disabledTag);
      }

      const sub = document.createElement("div");
      sub.className = "server-item-sub mono";
      sub.textContent =
        `members: ${(bundle.servers || []).join(", ")}` +
        (bundle.description ? ` · ${bundle.description}` : "") +
        (bundle.has_enabled_member === false ? " · Warning: no enabled member servers" : "");
      info.appendChild(title);
      info.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "action-row";

      const connectBtn = document.createElement("button");
      connectBtn.type = "button";
      connectBtn.className = "btn btn-brass-outline-sm mono";
      connectBtn.textContent = "Connect";
      connectBtn.dataset.connectBundle = bundle.id;
      connectBtn.addEventListener("click", () => openConnectDrawer(bundle.id, connectBtn, "bundle"));

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-outline-sm mono";
      copyBtn.textContent = "Copy URL";
      copyBtn.addEventListener("click", () => {
        copyTextWithToast(getPrimaryEndpointUrl(bundle));
      });

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-outline-sm mono";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => populateBundleForm(bundle));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-eclipse-sm mono";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => deleteBundle(bundle.id, delBtn));

      actions.appendChild(connectBtn);
      actions.appendChild(copyBtn);
      actions.appendChild(editBtn);
      actions.appendChild(delBtn);

      item.appendChild(info);
      item.appendChild(actions);
      list.appendChild(item);
    });
  }

  // Refresh member checkboxes preserving current selections and unsaved tool filter drafts
  snapshotBundleToolsInputs();
  const currentlyChecked = Array.from(document.querySelectorAll(".bundle-member-checkbox:checked")).map((el) => el.value);
  renderBundleMemberCheckboxes(data.servers || [], currentlyChecked);
}

export function populateBundleForm(bundle) {
  setState("editingBundleId", bundle.id);
  $("bundle-form-title").textContent = `EDIT VIRTUAL BUNDLE: /mcp/${bundle.id}`;
  $("bundle-form-mode-badge").textContent = "EDIT";
  $("bundle-id").value = bundle.id;
  $("bundle-id").disabled = true;
  $("bundle-description").value = bundle.description || "";
  if ($("bundle-host-alias")) $("bundle-host-alias").value = bundle.host_alias || "";
  if ($("bundle-scopes")) {
    $("bundle-scopes").value = Array.isArray(bundle.scopes) ? bundle.scopes.join(", ") : "";
  }
  bundleToolsDraft = {};
  if (bundle.tools && typeof bundle.tools === "object") {
    Object.entries(bundle.tools).forEach(([sid, cfg]) => {
      if (cfg && typeof cfg === "object") {
        bundleToolsDraft[sid] = {
          prefix: cfg.prefix || "",
          allow: Array.isArray(cfg.allow) ? cfg.allow.slice() : [],
          deny: Array.isArray(cfg.deny) ? cfg.deny.slice() : [],
        };
      }
    });
  }
  $("bundle-form-error").classList.add("hidden");
  $("bundle-form-error").textContent = "";
  renderBundleMemberCheckboxes((state.serversData && state.serversData.servers) || [], bundle.servers || []);
}

export function resetBundleForm() {
  setState("editingBundleId", null);
  bundleToolsDraft = {};
  $("bundle-form-title").textContent = "CREATE VIRTUAL BUNDLE";
  $("bundle-form-mode-badge").textContent = "CREATE";
  $("bundle-id").disabled = false;
  $("bundle-id").value = "";
  $("bundle-description").value = "";
  if ($("bundle-host-alias")) $("bundle-host-alias").value = "";
  if ($("bundle-scopes")) $("bundle-scopes").value = "";
  $("bundle-form-error").classList.add("hidden");
  $("bundle-form-error").textContent = "";
  renderBundleMemberCheckboxes((state.serversData && state.serversData.servers) || [], []);
}

export async function saveBundleForm(evt) {
  evt.preventDefault();
  const errEl = $("bundle-form-error");
  errEl.classList.add("hidden");
  errEl.textContent = "";

  const id = $("bundle-id").value.trim();
  const description = $("bundle-description").value.trim();
  const host_alias = $("bundle-host-alias") ? ($("bundle-host-alias").value.trim() || null) : null;
  const rawScopes = $("bundle-scopes") ? $("bundle-scopes").value.trim() : "";
  const scopes = rawScopes ? rawScopes.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) : [];
  const servers = Array.from(document.querySelectorAll(".bundle-member-checkbox:checked")).map((cb) => cb.value);

  snapshotBundleToolsInputs();
  const tools = {};
  servers.forEach((sid) => {
    const cfg = bundleToolsDraft[sid];
    if (!cfg) return;
    const entry = {};
    if (cfg.prefix) entry.prefix = cfg.prefix;
    if (Array.isArray(cfg.allow) && cfg.allow.length > 0) entry.allow = cfg.allow;
    if (Array.isArray(cfg.deny) && cfg.deny.length > 0) entry.deny = cfg.deny;
    if (Object.keys(entry).length > 0) {
      tools[sid] = entry;
    }
  });

  if (!id) {
    errEl.textContent = "Bundle ID is required (e.g. dev-kit).";
    errEl.classList.remove("hidden");
    return;
  }
  if (servers.length === 0) {
    errEl.textContent = "Select at least one member server for this bundle.";
    errEl.classList.remove("hidden");
    return;
  }

  const isEdit = Boolean(state.editingBundleId);
  const url = isEdit ? `/api/bundles/${encodeURIComponent(state.editingBundleId)}` : "/api/bundles";
  const method = isEdit ? "PUT" : "POST";
  const res = await apiFetch(url, {
    method,
    body: { id, description, host_alias, scopes, servers, tools },
  });

  if (res.ok && res.data) {
    if (hasReloadBannerCallback()) {
      invokeReloadBannerCallback(res.data.reload, isEdit ? `Updated bundle /mcp/${id}` : `Created bundle /mcp/${id}`);
    }
    showToast(isEdit ? `Bundle ${id} updated` : `Bundle ${id} created`);
    resetBundleForm();
    await invokeServersReloadCallback();
    await loadOverview();
  } else {
    errEl.textContent = formatApiError(res, "Failed to save bundle");
    errEl.classList.remove("hidden");
  }
}

export async function deleteBundle(bundleId, buttonEl = null) {
  const execute = async () => {
    const res = await apiFetch(`/api/bundles/${encodeURIComponent(bundleId)}`, { method: "DELETE" });
    if (res.ok && res.data) {
      if (hasReloadBannerCallback()) {
        invokeReloadBannerCallback(res.data.reload, `Deleted bundle /mcp/${bundleId}`);
      }
      showToast(`Deleted bundle /mcp/${bundleId}`);
      if (state.editingBundleId === bundleId) resetBundleForm();
      await invokeServersReloadCallback();
      await loadOverview();
    } else {
      showToast(formatApiError(res, "Failed to delete bundle"), true);
    }
  };
  if (buttonEl) {
    await armOrConfirmAction(buttonEl, {
      confirmLabel: "Confirm Delete?",
      busyLabel: "Deleting...",
      announceText: `Confirm deleting virtual bundle ${bundleId}. Click again to confirm or press Escape to cancel.`,
      onConfirm: execute,
    });
  } else {
    await execute();
  }
}

