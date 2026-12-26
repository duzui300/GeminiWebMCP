import { state, $ } from "./state.js";
import {
  apiFetch,
  showToast,
  armOrConfirmAction,
  createFocusTrap,
  initRovingTablist,
  registerEscapeHandler,
} from "./api.js";
import { loadOverview } from "./overview.js";

let serversReloadCallback = null;
let reloadBannerCallback = null;
let serverEditCallback = null;
let bundleToolsDraft = {};
let drawerFocusTrap = null;

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function isValidDnsLabel(label) {
  return Boolean(label && DNS_LABEL_RE.test(String(label).trim().toLowerCase()));
}

export function setServersReloadCallback(fn) {
  serversReloadCallback = typeof fn === "function" ? fn : null;
}

export function setReloadBannerCallback(fn) {
  reloadBannerCallback = typeof fn === "function" ? fn : null;
}

export function setServerEditCallback(fn) {
  serverEditCallback = typeof fn === "function" ? fn : null;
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

export function buildReverseProxySnippet(provider, baseDomain, servers, proxyPort, bundles = []) {
  const domain = baseDomain || "mcp.example.com";
  const validTargets = [];
  (servers || [])
    .filter((s) => s.enabled !== false)
    .forEach((srv) => {
      const label = (srv.host_alias || srv.id || "").trim().toLowerCase();
      if (isValidDnsLabel(label)) {
        validTargets.push({ label });
      }
    });
  (bundles || [])
    .filter((b) => b.has_enabled_member !== false)
    .forEach((b) => {
      const label = (b.host_alias || b.id || "").trim().toLowerCase();
      if (isValidDnsLabel(label)) {
        validTargets.push({ label });
      }
    });
  const targets = validTargets.length > 0 ? validTargets : [{ label: "default" }];
  const port = Number(proxyPort) || 8020;

  if (provider === "cloudflare") {
    const lines = [
      "# cloudflared config.yml — wildcard or per-server/bundle ingress to local OAuth proxy",
      "ingress:",
    ];
    targets.forEach((t) => {
      lines.push(`  - hostname: ${t.label}.${domain}`);
      lines.push(`    service: http://127.0.0.1:${port}`);
    });
    lines.push("  - service: http_status:404");
    return lines.join("\n");
  }

  if (provider === "caddy") {
    const blocks = targets.map((t) => {
      return [
        `${t.label}.${domain} {`,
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
  const hosts = targets.map((t) => `${t.label}.${domain}`).join(" ");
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

function createCopyUrlRow(labelText, urlText, subText = "", extraAction = null) {
  const row = document.createElement("div");
  row.className = "connect-url-row";

  const info = document.createElement("div");
  info.className = "connect-url-info";

  const lbl = document.createElement("div");
  lbl.className = "mono text-muted connect-url-label";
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

  const actions = document.createElement("div");
  actions.className = "action-row";

  if (extraAction) {
    actions.appendChild(extraAction);
  }

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn btn-outline-sm mono";
  copyBtn.textContent = "Copy URL";
  copyBtn.addEventListener("click", () => copyTextWithToast(urlText));
  actions.appendChild(copyBtn);

  row.appendChild(info);
  row.appendChild(actions);
  return row;
}

function createSubdomainWarningRow(kindLabel, targetObj, onSetAlias) {
  const row = document.createElement("div");
  row.className = "connect-url-row connect-subdomain-warning";
  row.setAttribute("role", "status");

  const info = document.createElement("div");
  info.className = "connect-url-info";

  const lbl = document.createElement("div");
  lbl.className = "mono text-eclipse connect-url-label";
  lbl.textContent = `${kindLabel}: ${targetObj.id} · INVALID DNS LABEL`;

  const msg = document.createElement("div");
  msg.className = "help-text mono";
  msg.textContent =
    `ID "${targetObj.id}" cannot be used as a subdomain label (RFC 1123 requires lowercase letters, digits, and hyphens only). Set a Host Alias to enable subdomain routing.`;

  info.appendChild(lbl);
  info.appendChild(msg);
  row.appendChild(info);

  if (typeof onSetAlias === "function") {
    const aliasBtn = document.createElement("button");
    aliasBtn.type = "button";
    aliasBtn.className = "btn btn-brass-outline-sm mono";
    aliasBtn.textContent = "Set Alias";
    aliasBtn.addEventListener("click", onSetAlias);
    row.appendChild(aliasBtn);
  }
  return row;
}

export function renderGeminiConnectPanel(data = state.serversData) {
  if (!data) return;

  // Update 3-mode tab active state
  document.querySelectorAll("[data-connect-mode]").forEach((btn) => {
    const isAct = btn.dataset.connectMode === state.connectMode;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
    btn.setAttribute("tabindex", isAct ? "0" : "-1");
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
        const connectBtn = document.createElement("button");
        connectBtn.type = "button";
        connectBtn.className = "btn btn-brass-outline-sm mono";
        connectBtn.textContent = "Connect";
        connectBtn.dataset.connectBundle = b.id;
        connectBtn.addEventListener("click", () => openConnectDrawer(b.id, connectBtn, "bundle"));
        bundlesWrap.appendChild(
          createCopyUrlRow(`BUNDLE: ${b.id} (${members})`, url, b.description || "", connectBtn)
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
  const hasCustomOverride = Boolean((state.customBaseDomain || "").trim());
  const subWrap = $("connect-subdomains-urls");
  if (subWrap) {
    subWrap.textContent = "";
    const servers = (data.servers || []).filter((s) => s.enabled !== false);
    const activeBundles = (data.bundles || []).filter((b) => b.has_enabled_member !== false);
    if (!baseDomain) {
      const empty = document.createElement("div");
      empty.className = "empty-cell mono";
      empty.textContent = "Enter a Base Domain (or set MCP_PUBLIC_BASE_DOMAIN) to compute per-server and per-bundle <label>.<base_domain>/mcp subdomain URLs.";
      subWrap.appendChild(empty);
    } else if (servers.length === 0 && activeBundles.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell mono";
      empty.textContent = "No enabled servers or active virtual bundles available.";
      subWrap.appendChild(empty);
    } else {
      const scheme = "https:" + "//";
      const resolveUrl = (target) => {
        if (!hasCustomOverride && target.subdomain_url) {
          return target.subdomain_url;
        }
        const label = (target.host_alias || target.id || "").trim().toLowerCase();
        return isValidDnsLabel(label) ? `${scheme}${label}.${baseDomain}/mcp` : "";
      };

      servers.forEach((srv) => {
        const url = resolveUrl(srv);
        if (url) {
          const tag = srv.host_alias ? `SERVER: ${srv.id} (alias: ${srv.host_alias})` : `SERVER: ${srv.id}`;
          subWrap.appendChild(createCopyUrlRow(tag, url));
        } else {
          subWrap.appendChild(
            createSubdomainWarningRow("SERVER", srv, serverEditCallback ? () => serverEditCallback(srv) : null)
          );
        }
      });

      activeBundles.forEach((bundle) => {
        const url = resolveUrl(bundle);
        if (url) {
          const tag = bundle.host_alias
            ? `BUNDLE: ${bundle.id} (alias: ${bundle.host_alias})`
            : `BUNDLE: ${bundle.id}`;
          subWrap.appendChild(createCopyUrlRow(tag, url, `members: ${(bundle.servers || []).join(", ")}`));
        } else {
          subWrap.appendChild(
            createSubdomainWarningRow("BUNDLE", bundle, () => {
              populateBundleForm(bundle);
              const aliasEl = $("bundle-host-alias");
              if (aliasEl) {
                aliasEl.focus();
                aliasEl.scrollIntoView({ behavior: "smooth", block: "center" });
              }
            })
          );
        }
      });
    }
  }

  // Reverse-proxy snippet generator
  document.querySelectorAll("[data-proxy-tab]").forEach((btn) => {
    const isAct = btn.dataset.proxyTab === state.proxySnippetTab;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
    btn.setAttribute("tabindex", isAct ? "0" : "-1");
  });
  const snippetPre = $("proxy-snippet-code");
  if (snippetPre) {
    snippetPre.setAttribute("aria-labelledby", `proxy-tab-${state.proxySnippetTab}`);
    const iso = (state.overview && state.overview.isolation) || {};
    const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
    snippetPre.textContent = buildReverseProxySnippet(
      state.proxySnippetTab,
      baseDomain,
      data.servers || [],
      proxyPort,
      data.bundles || []
    );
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

      const sub = document.createElement("div");
      sub.className = "server-item-sub mono";
      sub.textContent = `members: ${(bundle.servers || []).join(", ")}` + (bundle.description ? ` · ${bundle.description}` : "");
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
        copyTextWithToast(bundle.public_url || bundle.local_url || bundle.endpoint_path);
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
  state.editingBundleId = null;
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
    if (reloadBannerCallback) {
      reloadBannerCallback(res.data.reload, isEdit ? `Updated bundle /mcp/${id}` : `Created bundle /mcp/${id}`);
    }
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
      if (reloadBannerCallback) {
        reloadBannerCallback(res.data.reload, `Deleted bundle /mcp/${bundleId}`);
      }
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

  const kind = String(data.kind || "server").toLowerCase();
  const kindBadge = $("connect-drawer-kind-badge");
  if (kindBadge) {
    kindBadge.textContent = kind === "aggregated" ? "AGGREGATED" : (kind === "bundle" ? "BUNDLE" : "SERVER");
    kindBadge.classList.remove("hidden");
  }
  $("connect-drawer-server").textContent = `${data.endpoint_path} · ${data.primary_url}`;
  const membersEl = $("connect-drawer-members");
  if (membersEl) {
    if (Array.isArray(data.members) && data.members.length > 0) {
      membersEl.textContent = `Members (${data.members.length}): ${data.members.join(", ")}`;
      membersEl.classList.remove("hidden");
    } else {
      membersEl.textContent = "";
      membersEl.classList.add("hidden");
    }
  }
  const hostBanner = $("connect-drawer-host-banner");
  if (hostBanner) {
    hostBanner.classList.toggle("hidden", Boolean(data.public_host_configured));
  }

  const tabsWrap = $("connect-drawer-tabs");
  const clients = data.clients || [];
  if (!clients.some((c) => c.id === state.connectDrawerClient) && clients.length > 0) {
    state.connectDrawerClient = clients[0].id;
  }

  let activeClient = clients[0] || null;
  const existingBtns = Array.from(tabsWrap.querySelectorAll("[data-drawer-client]"));
  const sameClientOrder =
    existingBtns.length === clients.length &&
    clients.every((c, i) => existingBtns[i].dataset.drawerClient === c.id);

  if (sameClientOrder) {
    clients.forEach((c, i) => {
      const isAct = c.id === state.connectDrawerClient;
      if (isAct) activeClient = c;
      const btn = existingBtns[i];
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
      btn.setAttribute("tabindex", isAct ? "0" : "-1");
      if (btn.textContent !== c.label) {
        btn.textContent = c.label;
      }
    });
  } else {
    tabsWrap.textContent = "";
    clients.forEach((c) => {
      const isAct = c.id === state.connectDrawerClient;
      if (isAct) activeClient = c;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.id = `drawer-tab-${c.id}`;
      btn.setAttribute("role", "tab");
      btn.className = "drawer-tab-btn mono" + (isAct ? " active" : "");
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
      btn.setAttribute("aria-controls", "connect-drawer-panel");
      btn.setAttribute("tabindex", isAct ? "0" : "-1");
      btn.dataset.drawerClient = c.id;
      btn.textContent = c.label;
      btn.addEventListener("click", () => {
        state.connectDrawerClient = c.id;
        renderConnectDrawerContent();
      });
      tabsWrap.appendChild(btn);
    });
  }

  const drawerPanel = $("connect-drawer-panel");
  if (activeClient) {
    if (drawerPanel) {
      drawerPanel.setAttribute("aria-labelledby", `drawer-tab-${activeClient.id}`);
    }
    $("connect-drawer-client-label").textContent = activeClient.label.toUpperCase();
    $("connect-drawer-code").textContent = activeClient.snippet || "";
  }
  const cliEl = $("connect-drawer-cli");
  if (cliEl) {
    cliEl.textContent = data.cli_command || `python3 src/registry.py snippets ${data.server_id}`;
  }
}

export async function openConnectDrawer(targetId, triggerEl = null, kind = "server") {
  state.connectDrawerTriggerEl = triggerEl || document.activeElement;
  let endpoint;
  if (kind === "aggregated") {
    endpoint = "/api/aggregated/snippets";
  } else if (kind === "bundle") {
    endpoint = `/api/bundles/${encodeURIComponent(targetId)}/snippets`;
  } else {
    endpoint = `/api/servers/${encodeURIComponent(targetId)}/snippets`;
  }
  const res = await apiFetch(endpoint);
  if (!res.ok || !res.data) {
    showToast((res.data && (res.data.detail || res.data.error)) || "Failed to load client snippets", true);
    return;
  }
  state.connectDrawerServerId = targetId;
  state.connectDrawerData = res.data;
  state.connectDrawerClient = "gemini_web";
  renderConnectDrawerContent();

  $("connect-drawer-backdrop").classList.remove("hidden");
  const drawer = $("connect-drawer");
  drawer.classList.remove("hidden");
  if (!drawerFocusTrap) {
    drawerFocusTrap = createFocusTrap(drawer);
  }
  drawerFocusTrap.activate();
  const activeTab = drawer.querySelector('.drawer-tab-btn[aria-selected="true"]');
  if (activeTab) {
    activeTab.focus();
  } else {
    drawer.focus();
  }
}

export function closeConnectDrawer({ restoreFocus = true } = {}) {
  const drawer = $("connect-drawer");
  const backdrop = $("connect-drawer-backdrop");
  if (drawer) drawer.classList.add("hidden");
  if (backdrop) backdrop.classList.add("hidden");
  if (drawerFocusTrap) {
    drawerFocusTrap.deactivate();
  }
  state.connectDrawerServerId = null;
  if (restoreFocus && state.connectDrawerTriggerEl && typeof state.connectDrawerTriggerEl.focus === "function") {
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

  const modeTablist = $("connect-mode-tablist");
  if (modeTablist) {
    initRovingTablist(modeTablist, {
      onActivate: (tabBtn) => {
        if (tabBtn.dataset.connectMode) {
          state.connectMode = tabBtn.dataset.connectMode;
          renderGeminiConnectPanel();
        }
      },
    });
  }

  document.querySelectorAll("[data-proxy-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.proxySnippetTab = btn.dataset.proxyTab;
      renderGeminiConnectPanel();
    });
  });

  const proxyTablist = $("proxy-provider-tablist");
  if (proxyTablist) {
    initRovingTablist(proxyTablist, {
      onActivate: (tabBtn) => {
        if (tabBtn.dataset.proxyTab) {
          state.proxySnippetTab = tabBtn.dataset.proxyTab;
          renderGeminiConnectPanel();
        }
      },
    });
  }

  const drawerTabs = $("connect-drawer-tabs");
  if (drawerTabs) {
    initRovingTablist(drawerTabs, {
      onActivate: (tabBtn) => {
        if (tabBtn.dataset.drawerClient) {
          state.connectDrawerClient = tabBtn.dataset.drawerClient;
          renderConnectDrawerContent();
        }
      },
    });
  }

  const baseInput = $("connect-base-domain");
  if (baseInput) {
    baseInput.addEventListener("input", () => {
      state.customBaseDomain = baseInput.value;
      renderGeminiConnectPanel();
    });
  }

  const connectAggBtn = $("btn-connect-aggregated");
  if (connectAggBtn) {
    connectAggBtn.addEventListener("click", () => {
      openConnectDrawer("aggregated", connectAggBtn, "aggregated");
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

  registerEscapeHandler("connect-drawer", 60, () => {
    const drawer = $("connect-drawer");
    if (drawer && !drawer.classList.contains("hidden")) {
      closeConnectDrawer();
      return true;
    }
    return false;
  });
}
