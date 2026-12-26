import test from "node:test";
import assert from "node:assert/strict";

function installMinimalDom() {
  const elements = new Map();
  const appended = [];
  const toastEl = {
    textContent: "",
    classList: {
      classes: new Set(["hidden"]),
      add(...cls) { cls.forEach((c) => this.classes.add(c)); },
      remove(...cls) { cls.forEach((c) => this.classes.delete(c)); },
      toggle(c, force) {
        if (force === undefined) {
          if (this.classes.has(c)) this.classes.delete(c);
          else this.classes.add(c);
        } else if (force) this.classes.add(c);
        else this.classes.delete(c);
      },
      contains(c) { return this.classes.has(c); },
    },
    setAttribute() {},
    addEventListener() {},
  };
  const toastMsg = { textContent: "" };
  elements.set("global-toast", toastEl);
  elements.set("global-toast-msg", toastMsg);

  globalThis.window = {
    setTimeout(fn) { return 1; },
    clearTimeout() {},
  };
  globalThis.setTimeout = (fn) => {
    fn();
    return 1;
  };

  globalThis.document = {
    addEventListener() {},
    getElementById(id) {
      return elements.get(id) || null;
    },
    createElement(tag) {
      return {
        tagName: tag.toUpperCase(),
        href: "",
        download: "",
        clicked: false,
        removed: false,
        click() { this.clicked = true; },
        remove() { this.removed = true; },
      };
    },
    body: {
      appendChild(el) {
        appended.push(el);
        return el;
      },
    },
  };

  let createdUrls = [];
  let revokedUrls = [];
  globalThis.URL.createObjectURL = (blob) => {
    const u = `blob:mock-${createdUrls.length + 1}`;
    createdUrls.push({ url: u, size: blob.size, type: blob.type });
    return u;
  };
  globalThis.URL.revokeObjectURL = (u) => {
    revokedUrls.push(u);
  };

  return { toastMsg, appended, createdUrls, revokedUrls };
}

test("dom_utils: copyTextWithToast uses navigator.clipboard when available", async () => {
  const { toastMsg } = installMinimalDom();
  const copied = [];
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        async writeText(text) {
          copied.push(text);
        },
      },
    },
  });

  const { copyTextWithToast } = await import("../../src/admin_static/js/dom_utils.js");
  await copyTextWithToast("http://127.0.0.1:8020/mcp", "Aggregated URL");
  assert.deepEqual(copied, ["http://127.0.0.1:8020/mcp"]);
  assert.equal(toastMsg.textContent, "Copied Aggregated URL");
});

test("dom_utils: copyWithDownloadFallback triggers blob download when clipboard rejects", async () => {
  const { toastMsg, appended, createdUrls } = installMinimalDom();
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        async writeText() {
          throw new Error("denied");
        },
      },
    },
  });

  const { copyWithDownloadFallback } = await import("../../src/admin_static/js/dom_utils.js");
  await copyWithDownloadFallback("hello logs", "Copied logs", "wire-logs.txt", "text/plain;charset=utf-8");

  assert.equal(createdUrls.length, 1);
  assert.equal(appended.length, 1);
  assert.equal(appended[0].download, "wire-logs.txt");
  assert.equal(appended[0].clicked, true);
  assert.equal(appended[0].removed, true);
  assert.equal(toastMsg.textContent, "Clipboard unavailable — downloaded wire-logs.txt");
});

test("dom_utils: getPrimaryEndpointUrl prefers subdomain_url over public/local/endpoint_path", async () => {
  const { getPrimaryEndpointUrl, isSharedHostUrl } = await import("../../src/admin_static/js/dom_utils.js");

  const withSub = {
    subdomain_url: "https://alpha.mcp.example.com/mcp",
    public_url: "https://mcp.example.com/mcp/alpha",
    local_url: "http://127.0.0.1:8020/mcp/alpha",
    endpoint_path: "/mcp/alpha",
  };
  assert.equal(getPrimaryEndpointUrl(withSub), "https://alpha.mcp.example.com/mcp");
  assert.equal(isSharedHostUrl(withSub, "https://alpha.mcp.example.com/mcp"), false);
  assert.equal(isSharedHostUrl(withSub, "https://mcp.example.com/mcp/alpha"), true);

  const withoutSub = {
    subdomain_url: "",
    public_url: "https://mcp.example.com/mcp/beta",
    local_url: "http://127.0.0.1:8020/mcp/beta",
    endpoint_path: "/mcp/beta",
  };
  assert.equal(getPrimaryEndpointUrl(withoutSub), "https://mcp.example.com/mcp/beta");
  assert.equal(isSharedHostUrl(withoutSub, "https://mcp.example.com/mcp/beta"), true);

  const localOnly = { local_url: "http://127.0.0.1:8020/mcp/gamma", endpoint_path: "/mcp/gamma" };
  assert.equal(getPrimaryEndpointUrl(localOnly), "http://127.0.0.1:8020/mcp/gamma");
  assert.equal(isSharedHostUrl(localOnly, "http://127.0.0.1:8020/mcp/gamma"), true);

  assert.equal(getPrimaryEndpointUrl({ endpoint_path: "/mcp/delta" }), "/mcp/delta");
  assert.equal(getPrimaryEndpointUrl(null), "");
});

