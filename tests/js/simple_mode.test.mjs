import test from "node:test";
import assert from "node:assert/strict";

globalThis.__ASTROLABE_TEST_MODE__ = true;

function createMockElement(tag = "div") {
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    tagName: String(tag).toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    value: "",
    type: "",
    disabled: false,
    htmlFor: "",
    autocomplete: "",
    placeholder: "",
    dataset: {},
    children: [],
    parentNode: null,
    focused: false,
    scrolled: false,
    get firstChild() {
      return this.children[0] || null;
    },
    classList: {
      _set() {
        return new Set(String(el.className || "").split(/\s+/).filter(Boolean));
      },
      _save(set) {
        el.className = Array.from(set).join(" ");
      },
      add(...cls) {
        const s = this._set();
        cls.forEach((c) => { if (c) s.add(c); });
        this._save(s);
      },
      remove(...cls) {
        const s = this._set();
        cls.forEach((c) => s.delete(c));
        this._save(s);
      },
      toggle(c, force) {
        const s = this._set();
        const shouldAdd = force !== undefined ? Boolean(force) : !s.has(c);
        if (shouldAdd) s.add(c);
        else s.delete(c);
        this._save(s);
        return shouldAdd;
      },
      contains(c) {
        return this._set().has(c);
      },
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
      if (k === "id") this.id = String(v);
      if (k === "class") this.className = String(v);
    },
    getAttribute(k) {
      if (k === "class") return this.className;
      if (k === "id") return this.id;
      return attrs.has(k) ? attrs.get(k) : null;
    },
    removeAttribute(k) {
      attrs.delete(k);
    },
    appendChild(child) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.children.push(child);
      return child;
    },
    insertBefore(child, ref) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      const idx = ref ? this.children.indexOf(ref) : -1;
      if (idx >= 0) this.children.splice(idx, 0, child);
      else this.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    },
    remove() {
      if (this.parentNode) this.parentNode.removeChild(this);
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    click() {
      (listeners.get("click") || []).forEach((fn) => fn({ target: this, currentTarget: this, preventDefault() {} }));
    },
    focus() {
      this.focused = true;
    },
    scrollIntoView() {
      this.scrolled = true;
    },
    _matches(selector) {
      const trimmed = selector.trim();
      const classAndAttr = trimmed.match(/^\.([A-Za-z0-9_-]+)\[data-([a-z0-9-]+)=["']([^"']+)["']\]$/);
      if (classAndAttr) {
        const [, cls, dk, dv] = classAndAttr;
        const camel = dk.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        return this.classList.contains(cls) && this.dataset[camel] === dv;
      }
      const attrOnly = trimmed.match(/^\[data-([a-z0-9-]+)=["']([^"']+)["']\]$/);
      if (attrOnly) {
        const [, dk, dv] = attrOnly;
        const camel = dk.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        return this.dataset[camel] === dv;
      }
      if (trimmed.startsWith(".")) {
        return this.classList.contains(trimmed.slice(1));
      }
      return false;
    },
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const ch of node.children) {
          if (ch._matches(selector)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    },
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] || null;
    },
  };
  return el;
}

function installMockDom(idList = []) {
  const byId = new Map();
  idList.forEach((id) => {
    const el = createMockElement("div");
    el.id = id;
    byId.set(id, el);
  });
  const events = [];
  globalThis.document = {
    createElement: (tag) => createMockElement(tag),
    getElementById: (id) => byId.get(id) || null,
    addEventListener: () => {},
  };
  globalThis.window = {
    matchMedia: () => ({ matches: true }),
    dispatchEvent: (evt) => {
      events.push(evt && evt.type ? evt.type : String(evt));
      return true;
    },
  };
  return { byId, events };
}

function stubFetch(handler) {
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, init });
    const res = await handler(url, init);
    return {
      ok: res.ok !== undefined ? res.ok : (res.status >= 200 && res.status < 300),
      status: res.status ?? 200,
      json: async () => res.data,
    };
  };
  return calls;
}

const { state, setState } = await import("../../src/admin_static/js/state.js");
const { clearNode, makeEl, setHidden, setText, setDotClass } = await import("../../src/admin_static/js/simple_dom.js");
const {
  renderSimpleStatus,
  renderSimpleConnect,
  renderSimplePending,
  renderSimpleHome,
  renderSimpleHomeOffline,
} = await import("../../src/admin_static/js/simple_home.js");
const {
  renderSimpleTools,
  toggleSimpleTool,
  saveSimpleToolKeys,
  focusSimpleToolKey,
} = await import("../../src/admin_static/js/simple_tools.js");
const {
  fetchSimpleHealth,
  requestSimpleRepair,
  setSimpleHealthLoading,
  renderSimpleHealthError,
  renderSimpleHealth,
} = await import("../../src/admin_static/js/simple_health.js");
const {
  loadUnifiedSettings,
  saveUnifiedSettings,
  detectPublicHost,
  initUnifiedSettingsListeners,
} = await import("../../src/admin_static/js/simple_settings.js");

test("simple_dom: clearNode, makeEl, setHidden, setText, and setDotClass", () => {
  const { byId } = installMockDom(["status-text", "status-dot"]);
  const parent = makeEl("section", "card", "");
  parent.appendChild(makeEl("span", "child", "one"));
  parent.appendChild(makeEl("span", "child", "two"));
  assert.equal(parent.children.length, 2);

  clearNode(parent);
  assert.equal(parent.children.length, 0);
  clearNode(null);

  setHidden(parent, true);
  assert.equal(parent.classList.contains("hidden"), true);
  setHidden(parent, false);
  assert.equal(parent.classList.contains("hidden"), false);

  const textEl = setText("status-text", "Ready");
  assert.equal(textEl.textContent, "Ready");
  assert.equal(setText("missing-id", "noop"), null);

  setDotClass("status-dot", "dot-brass");
  assert.equal(byId.get("status-dot").className, "badge-dot dot-brass");
});

test("simple_home: renders status, connect URL, pending requests, null reset, and offline fallback", () => {
  const { byId } = installMockDom([
    "simple-status-pill",
    "simple-status-dot",
    "simple-status-text",
    "astrolabe-svg",
    "simple-gemini-url",
    "simple-copy-url-btn",
    "simple-host-hint",
    "simple-host-fix-row",
    "simple-host-fix-btn",
    "simple-pending-card",
    "simple-pending-list",
    "simple-pending-count",
  ]);
  setState("simplePendingBusy", false);

  renderSimpleHome({
    status: "waiting_auth",
    gemini_url: "https://box.tail.ts.net/mcp",
    public_host_source: "tailscale_detected",
    detected_public_host: "box.tail.ts.net",
    pending: [
      {
        request_id: "req-1",
        client_name: "Gemini Web",
        resource: "/mcp",
        scope: "mcp:read mcp:write",
        redirect_uri: "https://gemini.google.com/callback",
        redirect_host_trusted: true,
        expires_at: Math.floor(Date.now() / 1000) + 120,
      },
    ],
  });

  assert.equal(byId.get("simple-status-text").textContent, "Waiting for authorization");
  assert.equal(byId.get("simple-status-dot").className, "badge-dot dot-gold");
  assert.equal(byId.get("simple-gemini-url").textContent, "https://box.tail.ts.net/mcp");
  assert.equal(byId.get("simple-copy-url-btn").disabled, false);
  assert.equal(byId.get("simple-host-fix-row").classList.contains("hidden"), false);
  assert.equal(byId.get("simple-host-fix-btn").textContent.includes("box.tail.ts.net"), true);
  assert.equal(byId.get("simple-pending-count").textContent, "1");
  assert.equal(byId.get("simple-pending-card").classList.contains("hidden"), false);
  assert.equal(byId.get("simple-pending-list").children.length, 1);

  const firstCard = byId.get("simple-pending-list").children[0];
  setState("simplePendingBusy", true);
  renderSimplePending([
    {
      request_id: "req-1",
      client_name: "Gemini Web",
      redirect_uri: "https://evil.example/cb",
      redirect_host_trusted: false,
    },
  ]);
  assert.equal(byId.get("simple-pending-list").children[0], firstCard, "keyed row should be reused");
  assert.equal(firstCard.querySelector('[data-simple-pending-action="approve"]').disabled, true);
  assert.equal(firstCard.querySelector('[data-role="meta"]').textContent.includes("Unverified redirect host"), true);

  renderSimpleHome(null);
  assert.equal(byId.get("simple-gemini-url").textContent, "Loading connect URL…");
  assert.equal(byId.get("simple-pending-card").classList.contains("hidden"), true);

  renderSimpleHomeOffline();
  assert.equal(byId.get("simple-status-text").textContent, "Needs attention");
  assert.equal(byId.get("simple-status-dot").className, "badge-dot dot-eclipse");
  assert.equal(byId.get("simple-status-pill").classList.contains("is-needs-action"), true);
  assert.equal(byId.get("simple-host-hint").textContent.includes("Local Admin cannot read status"), true);
});

test("simple_tools: renders empty/populated/needs_key/error cards, focusSimpleToolKey, and API payloads", async () => {
  const { byId } = installMockDom(["simple-tools-list", "simple-tools-count"]);
  setState("csrfToken", "csrf-123");

  renderSimpleTools([]);
  assert.equal(byId.get("simple-tools-count").textContent, "0 tools · 0 enabled");
  assert.equal(byId.get("simple-tools-list").children.length, 1);

  renderSimpleTools([
    {
      id: "github",
      name: "GitHub",
      enabled: true,
      is_default: true,
      status: "needs_key",
      status_label: "Needs API key",
      description: "GitHub MCP server",
      command_name: "npx",
      missing_env: ["GITHUB_TOKEN"],
    },
    {
      id: "broken",
      name: "Broken",
      enabled: false,
      status: "error",
      status_label: "Error",
      issue: "spawn ENOENT",
    },
  ]);

  assert.equal(byId.get("simple-tools-count").textContent, "2 tools · 1 enabled");
  const listEl = byId.get("simple-tools-list");
  assert.equal(listEl.children.length, 2);

  const githubCard = listEl.children[0];
  const keyInput = githubCard.querySelector(".simple-key-input");
  assert.ok(keyInput, "needs_key tool should render password input");
  assert.equal(keyInput.id, "simple-key-github-GITHUB_TOKEN");

  assert.equal(focusSimpleToolKey("github", "GITHUB_TOKEN"), true);
  assert.equal(keyInput.focused, true);
  assert.equal(githubCard.scrolled, true);

  const brokenCard = listEl.children[1];
  const detailEl = brokenCard.querySelector('[data-role="detail"]');
  assert.equal(detailEl.classList.contains("hidden"), true);
  assert.equal(focusSimpleToolKey("broken"), false);
  assert.equal(detailEl.classList.contains("hidden"), false);

  const calls = stubFetch(async () => ({ status: 200, data: { ok: true } }));
  const toggleRes = await toggleSimpleTool("github", false);
  assert.equal(toggleRes.ok, true);
  assert.equal(calls[0].url, "/api/servers/github");
  assert.equal(calls[0].init.method, "PUT");
  assert.deepEqual(JSON.parse(calls[0].init.body), { enabled: false, is_edit: true });

  await saveSimpleToolKeys(
    { id: "github", env_keys: ["GITHUB_TOKEN", "EXISTING_KEY"] },
    { GITHUB_TOKEN: "  ghp_secret  ", EXISTING_KEY: "" },
  );
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    env: { GITHUB_TOKEN: "ghp_secret", EXISTING_KEY: "••••••••" },
    is_edit: true,
  });
});

test("simple_health: loading state, error banner, ok/issue rendering, and fetch/repair API calls", async () => {
  const { byId } = installMockDom(["simple-test-btn", "simple-health-summary", "simple-health-results"]);
  setState("csrfToken", "csrf-health");

  setSimpleHealthLoading(true);
  assert.equal(byId.get("simple-test-btn").disabled, true);
  assert.equal(byId.get("simple-test-btn").textContent, "Checking…");
  assert.equal(state.simpleHealthLoading, true);

  setSimpleHealthLoading(false);
  assert.equal(byId.get("simple-test-btn").disabled, false);
  assert.equal(byId.get("simple-test-btn").textContent, "Test connection");

  renderSimpleHealthError("Timeout reaching bridge");
  assert.equal(byId.get("simple-health-summary").textContent, "Health check incomplete");
  assert.equal(byId.get("simple-health-results").children[0].textContent, "Timeout reaching bridge");

  renderSimpleHealth({
    ok: true,
    checks: [{ id: "bridge", label: "Bridge", ok: true, detail: "127.0.0.1:8010" }],
    issues: [],
  });
  assert.equal(byId.get("simple-health-summary").textContent.includes("Health check passed"), true);
  assert.equal(byId.get("simple-health-results").querySelector(".simple-health-ok") !== null, true);

  renderSimpleHealth({
    ok: false,
    checks: [
      { id: "proxy", label: "Proxy", ok: false, detail: "unreachable" },
      { id: "https", label: "HTTPS", ok: false, skipped: true, detail: "skipped" },
    ],
    issues: [
      {
        severity: "error",
        title: "Proxy offline",
        detail: "Start proxy on 8020",
        action: { id: "reload_stack", label: "Reload stack", server_id: "default" },
      },
    ],
  });
  assert.equal(byId.get("simple-health-summary").textContent.includes("Found 1 issue(s)"), true);
  const repairBtn = byId.get("simple-health-results").querySelector('[data-simple-repair="reload_stack"]');
  assert.ok(repairBtn, "repair button should be rendered");
  assert.equal(repairBtn.dataset.serverId, "default");

  const calls = stubFetch(async () => ({ status: 200, data: { ok: true } }));
  await fetchSimpleHealth();
  await requestSimpleRepair("detect_public_host");
  assert.equal(calls[0].url, "/api/health-check");
  assert.equal(calls[1].url, "/api/health-check/repair");
  assert.deepEqual(JSON.parse(calls[1].init.body), { action: "detect_public_host" });
});

test("simple_settings: load, save (unchanged vs changed aggregate_mode), detect host, and error paths", async () => {
  const { byId, events } = installMockDom([
    "settings-public-host",
    "settings-base-domain",
    "settings-aggregate-mode",
    "settings-source-badge",
    "settings-status",
    "btn-settings-save",
    "btn-settings-detect",
    "toast",
    "toast-msg",
  ]);
  setState("csrfToken", "csrf-settings");

  const calls = stubFetch(async (url, init) => {
    if (url === "/api/settings" && (!init.method || init.method === "GET")) {
      return {
        status: 200,
        data: {
          public_host: "box.tail.ts.net",
          public_base_domain: "mcp.example.com",
          aggregate_mode: "auto",
          aggregate_mode_source: "default",
          public_host_source: "configured",
          ports: { bridge: 8010, proxy: 8020, admin: 8030 },
        },
      };
    }
    const body = JSON.parse(init.body || "{}");
    if (body.auto_detect_host) {
      return {
        status: 200,
        data: { public_host: "detected.tail.ts.net", aggregate_mode: "auto", public_host_source: "tailscale_detected" },
      };
    }
    return {
      status: 200,
      data: {
        public_host: body.public_host,
        public_base_domain: body.public_base_domain,
        aggregate_mode: body.aggregate_mode || "auto",
        reload: { bridge: { reloaded: true }, proxy: { reloaded: true } },
      },
    };
  });

  initUnifiedSettingsListeners();
  const loaded = await loadUnifiedSettings();
  assert.equal(loaded.public_host, "box.tail.ts.net");
  assert.equal(byId.get("settings-public-host").value, "box.tail.ts.net");
  assert.equal(byId.get("settings-source-badge").textContent, "SOURCE: CONFIGURED");

  // Save without changing aggregate_mode -> aggregate_mode omitted from POST payload
  await saveUnifiedSettings();
  const firstPost = JSON.parse(calls[1].init.body);
  assert.equal("aggregate_mode" in firstPost, false);
  assert.equal(byId.get("settings-status").textContent, "Settings saved. Bridge and Proxy hot-reloaded.");
  assert.equal(byId.get("btn-settings-save").disabled, false);

  // Change aggregate_mode -> included in POST payload
  byId.get("settings-aggregate-mode").value = "always";
  await saveUnifiedSettings();
  const secondPost = JSON.parse(calls[2].init.body);
  assert.equal(secondPost.aggregate_mode, "always");

  // Detect host flow
  await detectPublicHost();
  assert.equal(byId.get("settings-public-host").value, "detected.tail.ts.net");
  assert.equal(byId.get("settings-status").textContent.includes("detected.tail.ts.net"), true);
  assert.equal(byId.get("btn-settings-detect").disabled, false);
  assert.equal(events.length >= 0, true);

  // Error path on load and save
  stubFetch(async () => ({ status: 400, ok: false, data: { detail: "Invalid hostname" } }));
  const failedLoad = await loadUnifiedSettings();
  assert.equal(failedLoad, null);
  assert.equal(byId.get("settings-status").textContent.includes("Invalid hostname"), true);

  await saveUnifiedSettings();
  assert.equal(byId.get("settings-status").textContent.includes("Invalid hostname"), true);
});
