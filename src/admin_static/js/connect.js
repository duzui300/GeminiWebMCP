import { state, $ } from "./state.js";
import { apiFetch, showToast, armOrConfirmAction } from "./api.js";
import { loadOverview } from "./overview.js";

let serversReloadCallback = null;

export function setServersReloadCallback(fn) {
  serversReloadCallback = typeof fn === "function" ? fn : null;
}

export function copyTextWithToast(text, label = "") {
  const msg = label ? `Copied ${label}` : `Copied ${text}`;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(
      () => showToast(msg),
      () => showToast(text)
    );
  } else {
    showToast(text);
  }
}

export function getAggregatedUrl(data = state.serversData) {
  if (!data) return "http://127.0.0.1:8020/mcp";
  return data.aggregated_public_url || data.aggregated_local_url || "http://127.0.0.1:8020/mcp";
}

export function showGeminiConflictWarning(copiedServerId) {
  const banner = $("gemini-conflict-warning");
  if (!banner) return;
  const msg = $("gemini-conflict-msg");
  if (msg) {
    msg.textContent =
      `Copied /mcp/${copiedServerId}, but multiple MCP servers are enabled on the same host. ` +
      "Gemini Web deduplicates connectors that share a hostname — use Aggregated /mcp, a Virtual Bundle, or Subdomains instead.";
  }
  banner.classList.remove("hidden");
}

export function dismissGeminiConflictWarning() {
  const banner = $("gemini-conflict-warning");
  if (banner) banner.classList.add("hidden");
}

function getEffectiveBaseDomain(data = state.serversData) {
  const typed = (state.customBaseDomain || "").trim().toLowerCase().replace(/\.+$/, "");
  if (typed) return typed;
  const fromApi = (data && data.public_base_domain) ? String(data.public_base_domain).trim().toLowerCase() : "";
  if (fromApi) return fromApi;
  return "";
}

function buildReverseProxySnippet(provider, baseDomain, servers, proxyPort) {
  const domain = baseDomain || "mcp.example.com";
  const enabled = (servers || []).filter((s) => s.enabled !== false);
  const targets = enabled.length > 0 ? enabled : [{ id: "default", host_alias: null }];
  const port = Number(proxyPort) || 8020;

  if (provider === "cloudflare") {
    const lines = [
      "# cloudflared config.yml — wildcard or per-server ingress to local OAuth proxy",
      "ingress:",
    ];
    targets.forEach((srv) => {
      const label = srv.host_alias || srv.id;
      lines.push(`  - hostname: ${label}.${domain}`);
      lines.push(`    service: http://127.0.0.1:${port}`);
    });
    lines.push("  - service: http_status:404");
    return lines.join("\n");
  }

  if (provider === "caddy") {
    const blocks = targets.map((srv) => {
      const label = srv.host_alias || srv.id;
      return [
        `${label}.${domain} {`,
        `  reverse_proxy 127.0.0.1:${port} {`,
        "    header_up Host {host}",
        "    header_up X-Forwarded-Host {host}",
        "  }",
        "}",
      ].join("\n");
    });
    return blocks.join("\n\n");
  }

  // nginx
  const hosts = targets.map((srv) => `${srv.host_alias || srv.id}.${domain}`).join(" ");
  return [
    "server {",
    "  listen 443 ssl http2;",
    `  server_name ${hosts};`,
    "  location / {",
    `    proxy_pass http://127.0.0.1:${port};`,
    "    proxy_http_version 1.1;",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Forwarded-Host $host;",
    "    proxy_set_header Connection '';",
    "    proxy_buffering off;",
    "  }",
    "}",
  ].join("\n");
}

function createCopyUrlRow(labelText, urlText, subText = "") {
  const row = document.createElement("div");
  row.className = "connect-url-row";

  const info = document.createElement("div");
  info.style.minWidth = "0";
  info.style.flex = "1";

  const lbl = document.createElement("div");
  lbl.className = "mono text-muted";
  lbl.style.fontSize = "10px";
  lbl.textContent = labelText;

  const code = document.createElement("code");
  code.className = "connect-url-code mono";
  code.textContent = urlText;

  info.appendChild(lbl);
  info.appendChild(code);

  if (subText) {
    const sub = document.createElement("div");
    sub.className = "help-text mono";
    sub.textContent = subText;
    info.appendChild(sub);
  }

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn btn-outline-sm mono";
  copyBtn.textContent = "Copy URL";
  copyBtn.addEventListener("click", () => copyTextWithToast(urlText));

  row.appendChild(info);
  row.appendChild(copyBtn);
  return row;
}

export function renderGeminiConnectPanel(data = state.serversData) {
  if (!data) return;

  // Update 3-mode tab active state
  document.querySelectorAll("[data-connect-mode]").forEach((btn) => {
    const isAct = btn.dataset.connectMode === state.connectMode;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
  });
  ["aggregated", "bundles", "subdomains"].forEach((mode) => {
    const pane = $(`connect-pane-${mode}`);
    if (pane) pane.classList.toggle("hidden", state.connectMode !== mode);
  });

  // 1. Aggregated /mcp pane
  const aggUrl = getAggregatedUrl(data);
  const aggEl = $("connect-aggregated-url");
  if (aggEl) aggEl.textContent = aggUrl;
  const aggMeta = $("connect-aggregated-meta");
  if (aggMeta) {
    const enabledCount = data.enabled_count !== undefined
      ? data.enabled_count
      : (data.servers || []).filter((s) => s.enabled !== false).length;
    const hostNote = data.public_host
      ? `Public host: ${data.public_host}`
      : "MCP_PUBLIC_HOST unset (local loopback URL shown)";
    aggMeta.textContent = `${enabledCount} enabled server(s) · aggregate_mode=${data.aggregate_mode || "auto"} · ${hostNote}`;
  }

  // 2. Virtual Bundles pane
  const bundlesWrap = $("connect-bundles-urls");
  if (bundlesWrap) {
    bundlesWrap.textContent = "";
    const bundles = data.bundles || [];
    if (bundles.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell mono";
      empty.textContent = "No virtual bundles configured yet. Create one in the Virtual Bundles editor below.";
      bundlesWrap.appendChild(empty);
    } else {
      bundles.forEach((b) => {
        const url = b.public_url || b.local_url || b.endpoint_path;
        const members = (b.servers || []).join(", ");
        bundlesWrap.appendChild(
          createCopyUrlRow(`BUNDLE: ${b.id} (${members})`, url, b.description || "")
        );
      });
    }
  }

  // 3. Subdomains pane
  const baseInput = $("connect-base-domain");
  if (baseInput && !state.customBaseDomain && data.public_base_domain) {
    baseInput.value = data.public_base_domain;
  }
  const baseDomain = getEffectiveBaseDomain(data);
  const subWrap = $("connect-subdomains-urls");
  if (subWrap) {
    subWrap.textContent = "";
    const servers = (data.servers || []).filter((s) => s.enabled !== false);
    if (!baseDomain) {
      const empty = document.createElement("div");
      empty.className = "empty-cell mono";
      empty.textContent = "Enter a Base Domain (or set MCP_PUBLIC_BASE_DOMAIN) to compute per-server <id>.<base_domain>/mcp subdomain URLs.";
      subWrap.appendChild(empty);
    } else if (servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell mono";
      empty.textContent = "No enabled servers available.";
      subWrap.appendChild(empty);
    } else {
      const scheme = "https:" + "//";
      servers.forEach((srv) => {
        const label = srv.host_alias || srv.id;
        const url = `${scheme}${label}.${baseDomain}/mcp`;
        const tag = srv.host_alias ? `SERVER: ${srv.id} (alias: ${srv.host_alias})` : `SERVER: ${srv.id}`;
        subWrap.appendChild(createCopyUrlRow(tag, url));
      });
    }
  }

  // Reverse-proxy snippet generator
  document.querySelectorAll("[data-proxy-tab]").forEach((btn) => {
    const isAct = btn.dataset.proxyTab === state.proxySnippetTab;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
  });
  const snippetPre = $("proxy-snippet-code");
  if (snippetPre) {
    const iso = (state.overview && state.overview.isolation) || {};
    const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
    snippetPre.textContent = buildReverseProxySnippet(
      state.proxySnippetTab,
      baseDomain,
      data.servers || [],
      proxyPort
    );
  }
}

// ---------------------------------------------------------------------------
// Virtual Bundles Editor
// ---------------------------------------------------------------------------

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
    const txt = document.createElement("span");
    txt.textContent = srv.id + (srv.enabled === false ? " (disabled)" : "");
    lbl.appendChild(cb);
    lbl.appendChild(txt);
    container.appendChild(lbl);
  });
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

      const sub = document.createElement("div");
      sub.className = "server-item-sub mono";
      sub.textContent = `members: ${(bundle.servers || []).join(", ")}` + (bundle.description ? ` · ${bundle.description}` : "");
      info.appendChild(title);
      info.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "action-row";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-outline-sm mono";
      copyBtn.textContent = "Copy URL";
      copyBtn.addEventListener("click", () => {
        copyTextWithToast(bundle.public_url || bundle.local_url || bundle.endpoint_path);
      });

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-brass-outline-sm mono";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => populateBundleForm(bundle));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-eclipse-sm mono";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => deleteBundle(bundle.id, delBtn));

      actions.appendChild(copyBtn);
      actions.appendChild(editBtn);
      actions.appendChild(delBtn);

      item.appendChild(info);
      item.appendChild(actions);
      list.appendChild(item);
    });
  }

  // Refresh member checkboxes preserving current selections when editing
  const currentlyChecked = Array.from(document.querySelectorAll(".bundle-member-checkbox:checked")).map((el) => el.value);
  renderBundleMemberCheckboxes(data.servers || [], currentlyChecked);
}

export function populateBundleForm(bundle) {
  state.editingBundleId = bundle.id;
  $("bundle-form-title").textContent = `EDIT VIRTUAL BUNDLE: /mcp/${bundle.id}`;
  $("bundle-form-mode-badge").textContent = "EDIT";
  $("bundle-id").value = bundle.id;
  $("bundle-id").disabled = true;
  $("bundle-description").value = bundle.description || "";
  $("bundle-form-error").classList.add("hidden");
  $("bundle-form-error").textContent = "";
  renderBundleMemberCheckboxes((state.serversData && state.serversData.servers) || [], bundle.servers || []);
}

export function resetBundleForm() {
  state.editingBundleId = null;
  $("bundle-form-title").textContent = "CREATE VIRTUAL BUNDLE";
  $("bundle-form-mode-badge").textContent = "CREATE";
  $("bundle-id").disabled = false;
  $("bundle-id").value = "";
  $("bundle-description").value = "";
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
  const servers = Array.from(document.querySelectorAll(".bundle-member-checkbox:checked")).map((cb) => cb.value);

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
  const res = await apiFetch(url, { method, body: { id, description, servers } });

  if (res.ok && res.data) {
    showToast(isEdit ? `Bundle ${id} updated` : `Bundle ${id} created`);
    resetBundleForm();
    if (serversReloadCallback) await serversReloadCallback();
    await loadOverview();
  } else {
    errEl.textContent = (res.data && (res.data.detail || res.data.error)) || "Failed to save bundle";
    errEl.classList.remove("hidden");
  }
}

export async function deleteBundle(bundleId, buttonEl = null) {
  const execute = async () => {
    const res = await apiFetch(`/api/bundles/${encodeURIComponent(bundleId)}`, { method: "DELETE" });
    if (res.ok && res.data) {
      showToast(`Deleted bundle /mcp/${bundleId}`);
      if (state.editingBundleId === bundleId) resetBundleForm();
      if (serversReloadCallback) await serversReloadCallback();
      await loadOverview();
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Failed to delete bundle", true);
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

// ---------------------------------------------------------------------------
// Connect Client Slide-Over Drawer
// ---------------------------------------------------------------------------

function renderConnectDrawerContent() {
  const data = state.connectDrawerData;
  if (!data) return;

  $("connect-drawer-server").textContent = `${data.endpoint_path} · ${data.primary_url}`;
  const hostBanner = $("connect-drawer-host-banner");
  if (hostBanner) {
    hostBanner.classList.toggle("hidden", Boolean(data.public_host_configured));
  }

  const tabsWrap = $("connect-drawer-tabs");
  tabsWrap.textContent = "";
  const clients = data.clients || [];
  if (!clients.some((c) => c.id === state.connectDrawerClient) && clients.length > 0) {
    state.connectDrawerClient = clients[0].id;
  }

  let activeClient = clients[0] || null;
  clients.forEach((c) => {
    const isAct = c.id === state.connectDrawerClient;
    if (isAct) activeClient = c;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.role = "tab";
    btn.className = "drawer-tab-btn mono" + (isAct ? " active" : "");
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
    btn.dataset.drawerClient = c.id;
    btn.textContent = c.label;
    btn.addEventListener("click", () => {
      state.connectDrawerClient = c.id;
      renderConnectDrawerContent();
    });
    tabsWrap.appendChild(btn);
  });

  if (activeClient) {
    $("connect-drawer-client-label").textContent = activeClient.label.toUpperCase();
    $("connect-drawer-code").textContent = activeClient.snippet || "";
  }
  const cliEl = $("connect-drawer-cli");
  if (cliEl) {
    cliEl.textContent = data.cli_command || `python3 src/registry.py snippets ${data.server_id}`;
  }
}

export async function openConnectDrawer(serverId, triggerEl = null) {
  state.connectDrawerTriggerEl = triggerEl || document.activeElement;
  const res = await apiFetch(`/api/servers/${encodeURIComponent(serverId)}/snippets`);
  if (!res.ok || !res.data) {
    showToast((res.data && (res.data.detail || res.data.error)) || "Failed to load client snippets", true);
    return;
  }
  state.connectDrawerServerId = serverId;
  state.connectDrawerData = res.data;
  state.connectDrawerClient = "gemini_web";
  renderConnectDrawerContent();

  $("connect-drawer-backdrop").classList.remove("hidden");
  const drawer = $("connect-drawer");
  drawer.classList.remove("hidden");
  drawer.focus();
}

export function closeConnectDrawer() {
  const drawer = $("connect-drawer");
  const backdrop = $("connect-drawer-backdrop");
  if (drawer) drawer.classList.add("hidden");
  if (backdrop) backdrop.classList.add("hidden");
  state.connectDrawerServerId = null;
  if (state.connectDrawerTriggerEl && typeof state.connectDrawerTriggerEl.focus === "function") {
    state.connectDrawerTriggerEl.focus();
  }
  state.connectDrawerTriggerEl = null;
}

export function initConnectListeners() {
  document.querySelectorAll("[data-connect-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.connectMode = btn.dataset.connectMode;
      renderGeminiConnectPanel();
    });
  });

  document.querySelectorAll("[data-proxy-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.proxySnippetTab = btn.dataset.proxyTab;
      renderGeminiConnectPanel();
    });
  });

  const baseInput = $("connect-base-domain");
  if (baseInput) {
    baseInput.addEventListener("input", () => {
      state.customBaseDomain = baseInput.value;
      renderGeminiConnectPanel();
    });
  }

  const copyAggBtn = $("btn-copy-aggregated");
  if (copyAggBtn) {
    copyAggBtn.addEventListener("click", () => {
      copyTextWithToast(getAggregatedUrl(), "Aggregated /mcp URL");
    });
  }

  const conflictCopyAgg = $("btn-conflict-copy-aggregated");
  if (conflictCopyAgg) {
    conflictCopyAgg.addEventListener("click", () => {
      copyTextWithToast(getAggregatedUrl(), "Aggregated /mcp URL");
      dismissGeminiConflictWarning();
    });
  }

  const dismissConflict = $("btn-dismiss-conflict");
  if (dismissConflict) {
    dismissConflict.addEventListener("click", dismissGeminiConflictWarning);
  }

  const copyProxyBtn = $("btn-copy-proxy-snippet");
  if (copyProxyBtn) {
    copyProxyBtn.addEventListener("click", () => {
      const pre = $("proxy-snippet-code");
      if (pre && pre.textContent) {
        copyTextWithToast(pre.textContent, `${state.proxySnippetTab} snippet`);
      }
    });
  }

  const newBundleBtn = $("btn-new-bundle");
  if (newBundleBtn) newBundleBtn.addEventListener("click", resetBundleForm);
  const resetBundleBtn = $("btn-reset-bundle-form");
  if (resetBundleBtn) resetBundleBtn.addEventListener("click", resetBundleForm);
  const bundleForm = $("bundle-form");
  if (bundleForm) bundleForm.addEventListener("submit", saveBundleForm);

  // Connect Drawer listeners
  const closeDrawerBtn = $("btn-close-connect-drawer");
  if (closeDrawerBtn) closeDrawerBtn.addEventListener("click", closeConnectDrawer);
  const backdrop = $("connect-drawer-backdrop");
  if (backdrop) backdrop.addEventListener("click", closeConnectDrawer);

  const copyDrawerSnippet = $("btn-copy-drawer-snippet");
  if (copyDrawerSnippet) {
    copyDrawerSnippet.addEventListener("click", () => {
      const code = $("connect-drawer-code");
      if (code && code.textContent) {
        copyTextWithToast(code.textContent, "client snippet");
      }
    });
  }

  const copyDrawerUrl = $("btn-copy-drawer-url");
  if (copyDrawerUrl) {
    copyDrawerUrl.addEventListener("click", () => {
      if (state.connectDrawerData && state.connectDrawerData.primary_url) {
        copyTextWithToast(state.connectDrawerData.primary_url);
      }
    });
  }

  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape") {
      const drawer = $("connect-drawer");
      if (drawer && !drawer.classList.contains("hidden")) {
        evt.preventDefault();
        closeConnectDrawer();
      }
    }
  });
}
