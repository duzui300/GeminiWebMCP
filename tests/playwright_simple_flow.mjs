import { createHash, randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, "..");
const SRC = path.join(REPO, "src");

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function uniquePorts(count) {
  const ports = new Set();
  while (ports.size < count) ports.add(await freePort());
  return Array.from(ports);
}

function chaosCleanup(procs) {
  for (const proc of procs) {
    if (!proc || !proc.pid) continue;
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      try { process.kill(-proc.pid, "SIGTERM"); } catch (_) { try { proc.kill(); } catch (_e) {} }
    }
  }
}

function waitHealth(port, urlPath, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const req = http.request(
        { host: "127.0.0.1", port, path: urlPath, method: "GET", timeout: 1000 },
        (res) => {
          res.resume();
          if (res.statusCode >= 200 && res.statusCode < 300) return resolve();
          retry();
        }
      );
      req.on("error", retry);
      req.on("timeout", () => { req.destroy(); retry(); });
      req.end();
      function retry() {
        if (Date.now() > deadline) return reject(new Error(`health timeout ${port}${urlPath}`));
        setTimeout(attempt, 150);
      }
    };
    attempt();
  });
}

function rawHttp(port, method, reqPath, { hostHeader = null, headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : Buffer.from(body);
    const hdrs = Object.assign({}, headers);
    if (hostHeader) hdrs.Host = hostHeader;
    if (payload) hdrs["Content-Length"] = String(payload.length);
    const req = http.request(
      { host: "127.0.0.1", port, path: reqPath, method, headers: hdrs, timeout: 8000 },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        }));
      }
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("rawHttp timeout")));
    if (payload) req.write(payload);
    req.end();
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(`ASSERTION FAILED: ${message}`);
}

const FAKE_MCP = `import json, sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    try:
        msg = json.loads(raw)
    except ValueError:
        continue
    if "id" not in msg:
        continue
    mid = msg["id"]
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion") or "2025-03-26",
            "serverInfo": {"name": "playwright-tool", "version": "1.0"},
            "capabilities": {"tools": {}},
        }
    elif method == "tools/list":
        result = {"tools": [
            {"name": "alpha_tool", "description": "Alpha test tool"},
            {"name": "beta_tool", "description": "Beta test tool"},
        ]}
    elif method == "ping":
        result = {}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\\n")
    sys.stdout.flush()
`;

async function main() {
  const [bridgePort, proxyPort, adminPort] = await uniquePorts(3);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gwmcp-playwright-"));
  const ownerCode = "playwright-owner-" + randomBytes(6).toString("hex");
  fs.writeFileSync(path.join(tmp, "owner_code"), ownerCode, { mode: 0o600 });
  fs.writeFileSync(path.join(tmp, "env"), "MCP_PUBLIC_HOST=box.tail.ts.net\n", { mode: 0o600 });
  const fakeMcpPath = path.join(tmp, "fake_mcp.py");
  fs.writeFileSync(fakeMcpPath, FAKE_MCP, "utf8");

  const childEnv = {
    ...process.env,
    MCP_CONF_DIR: tmp,
    MCP_PROXY_CONF: tmp,
    MCP_BRIDGE_PORT: String(bridgePort),
    MCP_UPSTREAM_PORT: String(bridgePort),
    MCP_PROXY_PORT: String(proxyPort),
    MCP_ADMIN_PORT: String(adminPort),
    PYTHONUNBUFFERED: "1",
    PYTHONUTF8: "1",
  };
  for (const key of ["MCP_PUBLIC_HOST", "MCP_PUBLIC_BASE_DOMAIN", "MCP_AGGREGATE_MODE"]) {
    delete childEnv[key];
  }
  const logs = { bridge: "", proxy: "", admin: "" };
  const procs = [];
  let browser = null;
  let failed = false;
  try {
    const specs = [
      ["bridge", path.join(SRC, "bridge.py"), "/healthz", bridgePort],
      ["proxy", path.join(SRC, "server.py"), "/healthz", proxyPort],
      ["admin", path.join(SRC, "admin.py"), "/api/health", adminPort],
    ];
    const pyExe = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
    for (const [name, script] of specs) {
      const proc = spawn(pyExe, [script, "--conf-dir", tmp], {
        cwd: REPO,
        env: childEnv,
        stdio: ["ignore", "pipe", "pipe"],
        detached: process.platform !== "win32",
        windowsHide: true,
      });
      proc.stdout.on("data", (d) => { logs[name] += d.toString(); });
      proc.stderr.on("data", (d) => { logs[name] += d.toString(); });
      procs.push(proc);
    }
    await Promise.all(specs.map(([, , urlPath, port]) => waitHealth(port, urlPath)));

    const adminOrigin = `http://127.0.0.1:${adminPort}`;
    const proxyOrigin = "https://box.tail.ts.net";
    const cid = "mcp_cli_Playwright12345";
    const dcr = await rawHttp(proxyPort, "POST", "/oauth/register", {
      hostHeader: "box.tail.ts.net",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini Web Playwright",
        redirect_uris: ["https://gemini.google.com/cb"],
        token_endpoint_auth_method: "none",
      }),
    });
    assert(dcr.status === 201, `DCR failed: ${dcr.status} ${dcr.body}`);
    const clientId = JSON.parse(dcr.body).client_id;
    assert(clientId, "DCR did not return client_id");

    const launchOpts = { headless: true };
    if (process.env.PLAYWRIGHT_CHROME_PATH) {
      launchOpts.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
    }
    browser = await chromium.launch(launchOpts);
    const context = await browser.newContext();
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: adminOrigin });
    const page = await context.newPage();
    const consoleErrors = [];
    const pageErrors = [];
    const externalRequests = [];
    page.on("console", (msg) => { if (msg.type() === "error") consoleErrors.push(msg.text()); });
    page.on("pageerror", (err) => pageErrors.push(String(err)));
    page.on("request", (req) => {
      const url = req.url();
      if (!url.startsWith(adminOrigin) && !url.startsWith("data:") && !url.startsWith("blob:")) {
        externalRequests.push(url);
      }
    });

    const resp = await page.goto(adminOrigin + "/", { waitUntil: "domcontentloaded" });
    assert(resp && resp.status() === 200, "Admin page did not return 200");
    assert(resp.headers()["content-security-policy"] === "default-src 'self'", "CSP header mismatch");

    await page.waitForSelector("#login-gate:not(.hidden)");
    await page.fill("#owner-code-input", ownerCode);
    await page.click("#login-form button[type='submit']");
    await page.waitForSelector("#app-shell:not(.hidden)");
    await page.waitForSelector("#panel-home:not(.hidden)");
    await page.waitForSelector("#simple-workspace:not(.hidden)");
    assert(await page.isVisible(".pane-left"), "Left Astrolabe pane must remain visible in unified Home view");
    assert(await page.isVisible("#astrolabe-svg"), "Concentric Astrolabe SVG must remain visible in unified Home view");
    assert(await page.isVisible(".topbar-center"), "Topbar telemetry strip must remain visible in unified Home view");
    assert(await page.isVisible("#mcp-switcher"), "Topbar server switcher must remain visible in unified Home view");
    assert(await page.isVisible("#tab-home"), "Home / Quick Connect tab must be visible in unified tab bar");
    assert(await page.locator("#advanced-console").evaluate((el) => el.classList.contains("hidden")), "Advanced console must be hidden by default");
    assert(await page.locator("#tab-servers").evaluate((el) => el.classList.contains("hidden")), "Advanced tabs must be hidden by default");
    assert((await page.textContent("#simple-gemini-url")).trim() === `${proxyOrigin}/mcp`, "Auto-selected public HTTPS URL mismatch");
    const inlineStyles = await page.evaluate(() => document.querySelectorAll("[style]").length);
    assert(inlineStyles === 0, "Inline style attributes found under strict CSP");

    // 1. First MCP tool add from standard MCP JSON.
    const configJson = JSON.stringify({
      mcpServers: {
        playwright_tool: {
          command: process.platform === "win32" ? "python" : "python3",
          args: [fakeMcpPath],
          description: "Playwright local tool",
        },
      },
    });
    await page.fill("#simple-add-input", configJson);
    await page.click("#simple-add-btn");
    await page.waitForSelector(".simple-tool-card[data-server-id='playwright_tool']", { timeout: 15000 });
    const toolText = await page.textContent(".simple-tool-card[data-server-id='playwright_tool']");
    assert(toolText.includes("playwright_tool"), "Added tool card missing server id");

    // 2. One-click copy of Gemini URL.
    await page.click("#simple-copy-url-btn");
    await page.waitForTimeout(150);
    const clipboardText = await page.evaluate(() => navigator.clipboard.readText());
    assert(clipboardText === `${proxyOrigin}/mcp`, `Clipboard URL mismatch: ${clipboardText}`);
    const copyToast = await page.textContent("#global-toast-msg");
    assert(copyToast.includes("Gemini"), "Copy toast did not mention Gemini");

    // 3. Create real pending OAuth and approve via top card.
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const oauthQuery = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: "https://gemini.google.com/cb",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: randomBytes(12).toString("base64url"),
      scope: "mcp:read mcp:write",
      resource: `${proxyOrigin}/mcp`,
    }).toString();
    const authResp = await rawHttp(proxyPort, "GET", `/oauth/authorize?${oauthQuery}`, {
      hostHeader: "box.tail.ts.net",
      headers: { Accept: "text/html" },
    });
    assert(authResp.status === 200, `Authorize GET failed: ${authResp.status} ${authResp.body.slice(0, 200)}`);
    await page.waitForSelector("#simple-pending-card:not(.hidden)", { timeout: 10000 });
    const pendingText = await page.textContent("#simple-pending-card");
    assert(pendingText.includes("Gemini Web Playwright"), "Pending card missing client name");
    assert(pendingText.includes("gemini.google.com"), "Pending card must visibly display redirect host without hover");
    assert(await page.isVisible("#simple-pending-card .btn-brass"), "Approve button not visible");
    if (process.env.SCREENSHOT_DIR) {
      await page.screenshot({ path: path.join(process.env.SCREENSHOT_DIR, "wave20a-home-pending.png"), fullPage: false });
    }
    const stickyViewports = [
      { width: 1280, height: 800, label: "desktop-1280" },
      { width: 768, height: 1024, label: "tablet-768" },
      { width: 390, height: 844, label: "mobile-390" },
    ];
    for (const vp of stickyViewports) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.waitForTimeout(100);
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      await page.waitForTimeout(100);
      const afterScroll = await page.evaluate(() => {
        const topbar = document.querySelector(".topbar").getBoundingClientRect();
        const card = document.getElementById("simple-pending-card").getBoundingClientRect();
        const title = document.querySelector(".simple-pending-title").getBoundingClientRect();
        return { topbarBottom: topbar.bottom, cardTop: card.top, titleTop: title.top };
      });
      assert(
        afterScroll.cardTop >= afterScroll.topbarBottom - 1,
        `[${vp.label}] #simple-pending-card overlapped .topbar after scroll: cardTop=${afterScroll.cardTop}, topbarBottom=${afterScroll.topbarBottom}`
      );
      assert(
        afterScroll.titleTop >= afterScroll.topbarBottom - 1,
        `[${vp.label}] .simple-pending-title overlapped .topbar after scroll: titleTop=${afterScroll.titleTop}, topbarBottom=${afterScroll.topbarBottom}`
      );
      await page.evaluate(() => {
        const card = document.getElementById("simple-pending-card");
        if (card) card.scrollIntoView({ block: "start", behavior: "auto" });
      });
      await page.waitForTimeout(100);
      const afterJump = await page.evaluate(() => {
        const topbar = document.querySelector(".topbar").getBoundingClientRect();
        const card = document.getElementById("simple-pending-card").getBoundingClientRect();
        const title = document.querySelector(".simple-pending-title").getBoundingClientRect();
        return { topbarBottom: topbar.bottom, cardTop: card.top, titleTop: title.top };
      });
      assert(
        afterJump.cardTop >= afterJump.topbarBottom - 1,
        `[${vp.label}] #simple-pending-card overlapped .topbar after approve_pending jump: cardTop=${afterJump.cardTop}, topbarBottom=${afterJump.topbarBottom}`
      );
      assert(
        afterJump.titleTop >= afterJump.topbarBottom - 1,
        `[${vp.label}] .simple-pending-title overlapped .topbar after approve_pending jump: titleTop=${afterJump.titleTop}, topbarBottom=${afterJump.topbarBottom}`
      );
      if (process.env.SCREENSHOT_DIR) {
        await page.screenshot({
          path: path.join(process.env.SCREENSHOT_DIR, `wave22b-pending-${vp.label}.png`),
          fullPage: false,
        });
      }
    }
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(100);
    const pendingState = await page.evaluate(async () => (await fetch("/api/oauth/state")).json());
    assert(pendingState.pending.length >= 1, "Pending OAuth state missing");
    const requestId = pendingState.pending[0].request_id;
    await page.click("#simple-pending-card [data-simple-pending-action='approve']");
    await page.waitForFunction(() => {
      const card = document.getElementById("simple-pending-card");
      return card && card.classList.contains("hidden");
    }, null, { timeout: 10000 });
    const afterApprove = await page.evaluate(async () => (await fetch("/api/oauth/state")).json());
    assert(afterApprove.pending.every((p) => p.request_id !== requestId), "Approved pending still present");
    const statusResp = await rawHttp(proxyPort, "GET", `/oauth/authorize/status?id=${encodeURIComponent(requestId)}`);
    assert(statusResp.status === 200 && JSON.parse(statusResp.body).status === "approved", "OAuth status not approved");

    // 4. One-click health check verifies real tool probe and shows human issues.
    await page.click("#simple-test-btn");
    await page.waitForFunction(() => {
      const s = document.getElementById("simple-health-summary");
      const checks = document.querySelectorAll(".simple-health-check");
      return s && !s.textContent.includes("Not checked yet") && !s.textContent.includes("Checking") && checks.length >= 5;
    }, null, { timeout: 25000 });
    const healthSummary = await page.textContent("#simple-health-summary");
    const healthText = await page.textContent("#simple-health-results");
    const healthIssueTitles = await page.locator(".simple-health-issue-title").allTextContents();
    assert(healthSummary.includes("Health check") || healthSummary.includes("issue"), `Unexpected health summary: ${healthSummary}`);
    assert(healthText.includes("Local Bridge process"), "Health check missing bridge check");
    assert(healthText.includes("MCP tool health"), "Health check missing MCP tools check");
    assert(!healthText.includes("Local OAuth proxy is not running"), "Health check falsely flagged a running proxy");
    assert(!healthText.includes("Failed to start"), `Tool probe unexpectedly failed: ${healthText.slice(0, 400)}`);
    await page.waitForFunction(() => {
      const card = document.querySelector(".simple-tool-card[data-server-id='playwright_tool']");
      return card && card.textContent.includes("Connected · 2 tools");
    }, null, { timeout: 15000 });
    const cardAfterHealth = await page.textContent(".simple-tool-card[data-server-id='playwright_tool']");
    assert(cardAfterHealth.includes("Connected · 2 tools"), "Tool card did not show human connected label");

    // 5. Advanced toggle reveals technical console & tabs inside the same Astrolabe shell and returns to Home.
    if (process.env.SCREENSHOT_DIR) {
      await page.screenshot({ path: path.join(process.env.SCREENSHOT_DIR, "wave20a-home.png"), fullPage: false });
    }
    await page.click("#mode-toggle-btn");
    await page.waitForSelector("#advanced-console:not(.hidden)");
    assert(await page.isVisible(".pane-left"), "Left Astrolabe pane must remain visible in Advanced mode");
    assert(await page.isVisible("#astrolabe-svg"), "Astrolabe SVG must remain visible in Advanced mode");
    assert(await page.locator("#panel-home").evaluate((el) => el.classList.contains("hidden")), "Home panel should hide when technical tab is active");
    assert(await page.isVisible("#tab-home"), "Home tab must remain accessible in unified tab bar");
    assert(await page.isVisible("#tab-servers"), "Advanced tabs not visible");
    await page.waitForFunction(() => {
      const host = document.getElementById("settings-public-host");
      return host && host.value === "box.tail.ts.net";
    }, null, { timeout: 10000 });
    if (process.env.SCREENSHOT_DIR) {
      await page.screenshot({ path: path.join(process.env.SCREENSHOT_DIR, "wave20a-advanced.png"), fullPage: false });
    }
    await page.click("#btn-settings-save");
    await page.waitForFunction(() => {
      const status = document.getElementById("settings-status");
      return status && status.textContent.includes("hot-reloaded");
    }, null, { timeout: 10000 });

    // 5b. Reload with persisted Advanced mode must keep Workers active and Home hidden.
    assert(
      await page.evaluate(() => window.localStorage.getItem("astrolabe_mode")) === "advanced",
      "Expected astrolabe_mode=advanced to be persisted in localStorage"
    );
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForSelector("#app-shell:not(.hidden)");
    await page.waitForSelector("#advanced-console:not(.hidden)");
    const reloadedAdvancedState = await page.evaluate(() => {
      const adv = document.getElementById("advanced-console");
      const tabHome = document.getElementById("tab-home");
      const tabWorkers = document.getElementById("tab-workers");
      const panelHome = document.getElementById("panel-home");
      const panelWorkers = document.getElementById("panel-workers");
      return {
        advancedHidden: !adv || adv.classList.contains("hidden"),
        tabHomeActive: Boolean(tabHome && tabHome.classList.contains("active")),
        tabHomeSelected: tabHome ? tabHome.getAttribute("aria-selected") : null,
        tabWorkersActive: Boolean(tabWorkers && tabWorkers.classList.contains("active")),
        tabWorkersSelected: tabWorkers ? tabWorkers.getAttribute("aria-selected") : null,
        panelHomeHidden: Boolean(panelHome && panelHome.classList.contains("hidden")),
        panelWorkersHidden: Boolean(panelWorkers && panelWorkers.classList.contains("hidden")),
      };
    });
    assert(!reloadedAdvancedState.advancedHidden, `Advanced console hidden after reload: ${JSON.stringify(reloadedAdvancedState)}`);
    assert(!reloadedAdvancedState.tabHomeActive && reloadedAdvancedState.tabHomeSelected === "false", `Home tab remained active after reload: ${JSON.stringify(reloadedAdvancedState)}`);
    assert(reloadedAdvancedState.tabWorkersActive && reloadedAdvancedState.tabWorkersSelected === "true", `Workers tab not active after reload: ${JSON.stringify(reloadedAdvancedState)}`);
    assert(reloadedAdvancedState.panelHomeHidden, `Home panel remained visible after reload: ${JSON.stringify(reloadedAdvancedState)}`);
    assert(!reloadedAdvancedState.panelWorkersHidden, `Workers panel remained hidden after reload: ${JSON.stringify(reloadedAdvancedState)}`);
    assert(await page.isVisible("#panel-workers"), "Workers panel must be visible after advanced reload");
    assert(!(await page.isVisible("#panel-home")), "Home panel must not be visible after advanced reload");
    assert(await page.isVisible(".pane-left") && await page.isVisible("#astrolabe-svg"), "Astrolabe shell must remain visible after advanced reload");

    await page.click("#advanced-simple-toggle-btn");
    await page.waitForSelector("#panel-home:not(.hidden)");
    await page.waitForSelector("#simple-workspace:not(.hidden)");
    assert(await page.locator("#advanced-console").evaluate((el) => el.classList.contains("hidden")), "Advanced console should hide again");

    // 6. Responsive tablet viewport (768px) activates status drawer toggle without topbar overlap.
    await page.setViewportSize({ width: 768, height: 900 });
    await page.waitForTimeout(100);
    assert(await page.isVisible("#status-drawer-toggle"), "Status drawer toggle must activate at 768px tablet width");
    const tabletLayout = await page.evaluate(() => {
      const rects = ["#mcp-switcher", "#status-drawer-toggle", "#mode-toggle-btn"].map((sel) => {
        const el = document.querySelector(sel);
        const r = el ? el.getBoundingClientRect() : null;
        return r ? { sel, left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width } : null;
      }).filter(Boolean);
      let overlaps = [];
      for (let i = 0; i < rects.length; i++) {
        for (let j = i + 1; j < rects.length; j++) {
          const a = rects[i], b = rects[j];
          const horiz = a.left < b.right - 1 && b.left < a.right - 1;
          const vert = a.top < b.bottom - 1 && b.top < a.bottom - 1;
          if (horiz && vert) overlaps.push(`${a.sel}<->${b.sel}`);
        }
      }
      const switcher = rects.find((r) => r.sel === "#mcp-switcher");
      return { overlaps, switcherWidth: switcher ? switcher.width : 0 };
    });
    assert(tabletLayout.overlaps.length === 0, `Topbar overlap at 768px: ${tabletLayout.overlaps.join(", ")}`);
    assert(tabletLayout.switcherWidth >= 100, `MCP switcher crushed at 768px: ${tabletLayout.switcherWidth}px`);
    if (process.env.SCREENSHOT_DIR) {
      await page.screenshot({ path: path.join(process.env.SCREENSHOT_DIR, "wave20a-tablet-768.png"), fullPage: false });
    }

    // 7. Responsive mobile viewport still shows Home actions.
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(100);
    assert(await page.isVisible("#simple-copy-url-btn"), "Copy button missing on mobile viewport");
    assert(await page.isVisible("#simple-test-btn"), "Health button missing on mobile viewport");

    assert(externalRequests.length === 0, `Unexpected external requests: ${externalRequests.join(", ")}`);
    assert(pageErrors.length === 0, `Page errors: ${pageErrors.join(" | ")}`);
    assert(consoleErrors.length === 0, `Console errors (CSP/JS): ${consoleErrors.join(" | ")}`);

    console.log("PLAYWRIGHT_SIMPLE_FLOW_OK", JSON.stringify({
      adminOrigin,
      clientId,
      healthSummary: healthSummary.trim(),
      copiedUrl: clipboardText,
      healthIssues: healthIssueTitles,
      toolStatus: cardAfterHealth.trim().replace(/\s+/g, " "),
    }));
  } catch (err) {
    failed = true;
    console.error("PLAYWRIGHT_SIMPLE_FLOW_FAILED:", err && err.stack ? err.stack : err);
    console.error("--- bridge log tail ---\n" + logs.bridge.slice(-2000));
    console.error("--- proxy log tail ---\n" + logs.proxy.slice(-2000));
    console.error("--- admin log tail ---\n" + logs.admin.slice(-2000));
  } finally {
    if (browser) await browser.close().catch(() => {});
    chaosCleanup(procs);
    await new Promise((r) => setTimeout(r, 300));
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {}
  }
  process.exit(failed ? 1 : 0);
}

main();
