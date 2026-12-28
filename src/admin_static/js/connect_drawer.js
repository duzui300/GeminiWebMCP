import { state, $, setState } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { showToast, createFocusTrap } from "./ui_helpers.js";

let drawerFocusTrap = null;

// ---------------------------------------------------------------------------
// Connect Client Slide-Over Drawer
// ---------------------------------------------------------------------------

export function renderConnectDrawerContent() {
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
  const warningBanner = $("connect-drawer-warning-banner");
  if (warningBanner) {
    const isDisabledBundle = data.has_enabled_member === false;
    const matchedServer = kind === "server" && state.serversData && Array.isArray(state.serversData.servers)
      ? state.serversData.servers.find((s) => s.id === (data.server_id || state.connectDrawerServerId))
      : null;
    const isDisabledServer =
      data.enabled === false ||
      Boolean(data.server && data.server.enabled === false) ||
      Boolean(matchedServer && matchedServer.enabled === false);
    const warningMsg = isDisabledBundle
      ? (data.warning || "This virtual bundle has no enabled member servers. Enable at least one member server before connecting clients.")
      : isDisabledServer
        ? (data.warning || "This MCP server is currently disabled. Enable it before connecting clients.")
        : (data.warning || "");
    if (warningMsg) {
      warningBanner.textContent = warningMsg;
      warningBanner.classList.remove("hidden");
    } else {
      warningBanner.textContent = "";
      warningBanner.classList.add("hidden");
    }
  }

  const tabsWrap = $("connect-drawer-tabs");
  const clients = data.clients || [];
  if (!clients.some((c) => c.id === state.connectDrawerClient) && clients.length > 0) {
    setState("connectDrawerClient", clients[0].id);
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
        setState("connectDrawerClient", c.id);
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
  setState("connectDrawerTriggerEl", triggerEl || document.activeElement);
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
    showToast(formatApiError(res, "Failed to load client snippets"), true);
    return;
  }
  setState("connectDrawerServerId", targetId);
  setState("connectDrawerData", res.data);
  setState("connectDrawerClient", "gemini_web");
  renderConnectDrawerContent();

  const appShell = $("app-shell");
  if (appShell) appShell.setAttribute("inert", "");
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
  const appShell = $("app-shell");
  if (appShell) appShell.removeAttribute("inert");
  if (drawer) drawer.classList.add("hidden");
  if (backdrop) backdrop.classList.add("hidden");
  if (drawerFocusTrap) {
    drawerFocusTrap.deactivate();
  }
  setState("connectDrawerServerId", null);
  if (restoreFocus && state.connectDrawerTriggerEl && typeof state.connectDrawerTriggerEl.focus === "function") {
    state.connectDrawerTriggerEl.focus();
  }
  setState("connectDrawerTriggerEl", null);
}

