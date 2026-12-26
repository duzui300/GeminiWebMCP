import { state, $, setState } from "./state.js";
import { initRovingTablist, registerEscapeHandler } from "./api.js";
import { copyTextWithToast, getPrimaryEndpointUrl } from "./dom_utils.js";
import {
  renderBundleMemberCheckboxes,
  renderBundlesList,
  populateBundleForm,
  resetBundleForm,
  saveBundleForm,
  deleteBundle,
} from "./bundles.js";
import {
  renderConnectDrawerContent,
  openConnectDrawer,
  closeConnectDrawer,
} from "./connect_drawer.js";

export {
  copyTextWithToast,
  renderBundleMemberCheckboxes,
  renderBundlesList,
  populateBundleForm,
  resetBundleForm,
  saveBundleForm,
  deleteBundle,
  openConnectDrawer,
  closeConnectDrawer,
};

let serversReloadCallback = null;
let reloadBannerCallback = null;
let serverEditCallback = null;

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

export async function invokeServersReloadCallback() {
  if (serversReloadCallback) {
    await serversReloadCallback();
  }
}

export function hasReloadBannerCallback() {
  return Boolean(reloadBannerCallback);
}

export function invokeReloadBannerCallback(reloadInfo, prefix) {
  if (reloadBannerCallback) {
    reloadBannerCallback(reloadInfo, prefix);
  }
}

export function getAggregatedUrl(data = state.serversData) {
  if (!data) return "http://127.0.0.1:8020/mcp";
  return data.aggregated_public_url || data.aggregated_local_url || "http://127.0.0.1:8020/mcp";
}

export function isAggregateModeActive(data = state.serversData, enabledCountOverride = null) {
  if (!data) return true;
  if (typeof data.aggregate_active === "boolean") {
    return data.aggregate_active;
  }
  const effectiveMode = String(data.effective_aggregate_mode || data.aggregate_mode || "auto").toLowerCase();
  if (effectiveMode === "default") return false;
  if (effectiveMode === "aggregated") return true;
  if (typeof enabledCountOverride === "number") return enabledCountOverride >= 2;
  if (typeof data.enabled_count === "number") return data.enabled_count >= 2;
  if (Array.isArray(data.servers)) {
    return data.servers.filter((s) => s.enabled !== false).length >= 2;
  }
  return true;
}

export function showGeminiConflictWarning(copiedServerId, data = state.serversData) {
  const banner = $("gemini-conflict-warning");
  if (!banner) return;
  const aggActive = isAggregateModeActive(data);
  const msg = $("gemini-conflict-msg");
  if (msg) {
    if (!aggActive) {
      msg.textContent =
        `Copied /mcp/${copiedServerId}, but multiple MCP servers are enabled on the same host and Aggregated /mcp is inactive. ` +
        "Gemini Web deduplicates connectors that share a hostname — use a Virtual Bundle or dedicated Subdomains instead.";
    } else {
      msg.textContent =
        `Copied /mcp/${copiedServerId}, but multiple MCP servers are enabled on the same host. ` +
        "Gemini Web deduplicates connectors that share a hostname — use Aggregated /mcp, a Virtual Bundle, or Subdomains instead.";
    }
  }
  const copyAggBtn = $("btn-conflict-copy-aggregated");
  if (copyAggBtn) {
    copyAggBtn.classList.toggle("hidden", !aggActive);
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

function createCopyUrlRow(labelText, urlText, subText = "", extraAction = null, badgeText = "") {
  const row = document.createElement("div");
  row.className = "connect-url-row";

  const info = document.createElement("div");
  info.className = "connect-url-info";

  const lbl = document.createElement("div");
  lbl.className = "mono text-muted connect-url-label";
  lbl.textContent = labelText;

  if (badgeText) {
    const badge = document.createElement("span");
    badge.className = "state-pill is-error";
    badge.textContent = badgeText;
    lbl.appendChild(badge);
  }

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
  const enabledCount = data.enabled_count !== undefined
    ? data.enabled_count
    : (data.servers || []).filter((s) => s.enabled !== false).length;
  const effectiveMode = String(data.effective_aggregate_mode || data.aggregate_mode || "auto").toLowerCase();
  const aggActive = isAggregateModeActive(data, enabledCount);
  const aggMeta = $("connect-aggregated-meta");
  if (aggMeta) {
    const hostNote = data.public_host
      ? `Public host: ${data.public_host}`
      : "MCP_PUBLIC_HOST unset (local loopback URL shown)";
    const statusNote = aggActive ? "" : " · INACTIVE (routes to default server)";
    aggMeta.textContent = `${enabledCount} enabled server(s) · aggregate_mode=${effectiveMode}${statusNote} · ${hostNote}`;
  }
  const aggInactiveBanner = $("connect-aggregated-inactive-banner");
  if (aggInactiveBanner) {
    if (!aggActive) {
      aggInactiveBanner.textContent =
        `Aggregated /mcp is currently inactive (aggregate_mode=${effectiveMode}). ` +
        "Requests to /mcp route to the default server — use Virtual Bundles or Subdomains for multi-server access.";
      aggInactiveBanner.classList.remove("hidden");
    } else {
      aggInactiveBanner.textContent = "";
      aggInactiveBanner.classList.add("hidden");
    }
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
        const url = getPrimaryEndpointUrl(b);
        const members = (b.servers || []).join(", ");
        const isDisabled = b.has_enabled_member === false;
        const subText = isDisabled
          ? (b.description ? `${b.description} · ` : "") + "Disabled: no member servers are enabled."
          : (b.description || "");
        const connectBtn = document.createElement("button");
        connectBtn.type = "button";
        connectBtn.className = "btn btn-brass-outline-sm mono";
        connectBtn.textContent = "Connect";
        connectBtn.dataset.connectBundle = b.id;
        connectBtn.addEventListener("click", () => openConnectDrawer(b.id, connectBtn, "bundle"));
        bundlesWrap.appendChild(
          createCopyUrlRow(
            `BUNDLE: ${b.id} (${members})`,
            url,
            subText,
            connectBtn,
            isDisabled ? "DISABLED" : ""
          )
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


export function initConnectListeners() {
  document.querySelectorAll("[data-connect-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setState("connectMode", btn.dataset.connectMode);
      renderGeminiConnectPanel();
    });
  });

  const modeTablist = $("connect-mode-tablist");
  if (modeTablist) {
    initRovingTablist(modeTablist, {
      onActivate: (tabBtn) => {
        if (tabBtn.dataset.connectMode) {
          setState("connectMode", tabBtn.dataset.connectMode);
          renderGeminiConnectPanel();
        }
      },
    });
  }

  document.querySelectorAll("[data-proxy-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setState("proxySnippetTab", btn.dataset.proxyTab);
      renderGeminiConnectPanel();
    });
  });

  const proxyTablist = $("proxy-provider-tablist");
  if (proxyTablist) {
    initRovingTablist(proxyTablist, {
      onActivate: (tabBtn) => {
        if (tabBtn.dataset.proxyTab) {
          setState("proxySnippetTab", tabBtn.dataset.proxyTab);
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
          setState("connectDrawerClient", tabBtn.dataset.drawerClient);
          renderConnectDrawerContent();
        }
      },
    });
  }

  const baseInput = $("connect-base-domain");
  if (baseInput) {
    baseInput.addEventListener("input", () => {
      setState("customBaseDomain", baseInput.value);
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
