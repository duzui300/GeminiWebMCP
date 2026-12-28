import { state, $, setState } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { showToast, updateTabBarOverflow } from "./ui_helpers.js";
import { copyTextWithToast } from "./dom_utils.js";

let diagnosticsReqSeq = 0;

const DEFAULT_CATEGORIES = [
  { id: "runtime_registry", label: "Runtime & Registry" },
  { id: "config_secrets", label: "Config & Secrets" },
  { id: "service_health", label: "Service Health" },
  { id: "public_exposure", label: "Public Exposure" },
];

const URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const KNOWN_CLI_RE = /^(?:python3?|py|node|npx|uvx|npm|chmod|chown|curl|tailscale|systemctl|launchctl|cloudflared|caddy|nginx|export|mcp-auth-proxy|icacls|powershell(?:\.exe)?|pwsh|docker|git|pip3?|bash|sh|sudo|lsof|ss|netstat)\s+\S/i;
const POWERSHELL_CMDLET_RE = /^[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\s+\S/;
const CHMOD_CHOWN_RE = /^(?:chmod|chown)\s+/i;
const CHMOD_CHOWN_COMPLETE_RE = /^(?:chmod|chown)\s+\S+\s+\S/i;
const SEQUENTIAL_CONNECTOR_RE = /^\s*(?:,|;|&&|\band(?:\s+then)?\b|\bthen\b)(?:\s+(?:and|then|run|execute))*\s*$/i;

function isLikelyCommand(candidate) {
  const s = String(candidate || "").trim();
  if (!s || !/\s/.test(s)) return false;
  if (URL_RE.test(s)) return false;
  if (CHMOD_CHOWN_RE.test(s)) {
    return CHMOD_CHOWN_COMPLETE_RE.test(s);
  }
  return KNOWN_CLI_RE.test(s) || POWERSHELL_CMDLET_RE.test(s);
}

export function extractCopyableCommand(remediation) {
  const text = String(remediation || "").trim();
  if (!text) return "";
  const rawMatches = Array.from(text.matchAll(/`([^`]+)`/g));
  if (rawMatches.length > 0) {
    const cmds = [];
    for (const m of rawMatches) {
      const cmd = m[1].trim();
      if (isLikelyCommand(cmd)) {
        cmds.push({ cmd, start: m.index, end: m.index + m[0].length });
      }
    }
    if (cmds.length === 0) return "";
    const selected = [cmds[0].cmd];
    for (let i = 1; i < cmds.length; i += 1) {
      const between = text.slice(cmds[i - 1].end, cmds[i].start);
      if (SEQUENTIAL_CONNECTOR_RE.test(between)) {
        selected.push(cmds[i].cmd);
      } else {
        break;
      }
    }
    return selected.join(" && ");
  }
  if (!/[.!?]$/.test(text) && isLikelyCommand(text)) {
    return text;
  }
  return "";
}

function appendFormattedRemediation(container, remediation) {
  const text = String(remediation || "");
  const parts = text.split(/(`[^`]+`)/g);
  parts.forEach((part) => {
    if (!part) return;
    if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
      const code = document.createElement("code");
      code.textContent = part.slice(1, -1);
      container.appendChild(code);
    } else {
      container.appendChild(document.createTextNode(part));
    }
  });
}

function copyCommandText(text, btn) {
  const onCopied = () => {
    if (btn) {
      const orig = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => {
        if (btn.isConnected) btn.textContent = orig;
      }, 1400);
    }
    showToast("Copied remediation command");
  };
  return copyTextWithToast(text, "remediation command", { onSuccess: onCopied });
}

export async function loadDiagnostics({ refresh = false } = {}) {
  const seq = ++diagnosticsReqSeq;
  const reqLocalOnly = Boolean(state.diagnosticsLocalOnly);
  setState("diagnosticsLoading", true);
  const runBtn = $("btn-run-diagnostics");
  if (runBtn) {
    runBtn.disabled = true;
    runBtn.textContent = "Running...";
  }
  try {
    const params = new URLSearchParams();
    if (reqLocalOnly) params.set("local_only", "1");
    if (refresh) params.set("refresh", "1");
    const qs = params.toString();
    const res = await apiFetch(`/api/diagnostics${qs ? `?${qs}` : ""}`);
    if (seq !== diagnosticsReqSeq || reqLocalOnly !== Boolean(state.diagnosticsLocalOnly)) {
      return null;
    }
    if (!res.ok || !res.data) {
      showToast(formatApiError(res, "Diagnostics failed"), true);
      return null;
    }
    setState("diagnosticsData", res.data);
    renderDiagnostics(res.data);
    if (refresh) {
      showToast(
        res.data.ok
          ? "Readiness diagnostics completed (no failures)"
          : "Readiness diagnostics completed with issues",
        !res.data.ok
      );
    }
    return res.data;
  } finally {
    if (seq === diagnosticsReqSeq) {
      setState("diagnosticsLoading", false);
      if (runBtn) {
        runBtn.disabled = false;
        runBtn.textContent = "Run Diagnostics";
      }
    }
  }
}

export function renderDiagnostics(report) {
  if (!report) return;
  setState("diagnosticsRendered", true);
  const summary = report.summary || {};
  const passCount = Number(summary.pass || 0);
  const warnCount = Number(summary.warn || 0);
  const failCount = Number(summary.fail || 0);
  const skipCount = Number(summary.skip || 0);
  const overall = String(
    report.overall_status || (failCount > 0 ? "ECLIPSE" : warnCount > 0 ? "DEGRADED" : "SEALED")
  ).toUpperCase();

  // Summary bar
  const dot = $("diag-status-dot");
  const label = $("diag-overall-label");
  if (dot) {
    dot.className = "badge-dot " + (overall === "ECLIPSE" ? "dot-eclipse" : "dot-brass");
  }
  if (label) {
    label.textContent = overall;
    label.className =
      "diag-overall-label ceremonial " +
      (overall === "ECLIPSE" ? "text-eclipse" : "text-brass");
  }
  const setTxt = (id, val) => {
    const el = $(id);
    if (el) el.textContent = val;
  };
  setTxt("diag-count-pass", `${passCount} PASS`);
  setTxt("diag-count-warn", `${warnCount} WARN`);
  setTxt("diag-count-fail", `${failCount} FAIL`);
  setTxt("diag-count-skip", `${skipCount} SKIP`);

  // Tab badge pill showing failing + warning count
  const issueCount = failCount + warnCount;
  const badge = $("tab-diagnostics-badge");
  if (badge) {
    badge.textContent = String(issueCount);
    badge.classList.toggle("hidden", issueCount === 0);
    badge.classList.toggle("is-eclipse", failCount > 0);
    window.requestAnimationFrame(updateTabBarOverflow);
  }

  // Context warnings (missing MCP_PUBLIC_HOST, synthetic fallback, registry_error)
  const ctx = report.context || {};
  const ctxWarnings = [];
  if (ctx.registry_error) {
    ctxWarnings.push(`Registry parse/load error: ${ctx.registry_error}`);
  }
  if (ctx.registry_synthetic) {
    ctxWarnings.push(
      "Registry is running in synthetic fallback mode (no mcp_servers.json saved yet). Save a server in MCP Servers to persist."
    );
  }
  if (ctx.public_host_configured === false) {
    ctxWarnings.push(
      "MCP_PUBLIC_HOST is unset — remote clients (Gemini Web / ChatGPT) require a public HTTPS hostname."
    );
  }
  const warnBox = $("diag-context-warnings");
  if (warnBox) {
    warnBox.textContent = "";
    if (ctxWarnings.length === 0) {
      warnBox.classList.add("hidden");
    } else {
      ctxWarnings.forEach((msg) => {
        const line = document.createElement("div");
        line.className = "diag-context-warning-line";
        line.textContent = msg;
        warnBox.appendChild(line);
      });
      warnBox.classList.remove("hidden");
    }
  }

  // Grouped checklist cards
  const container = $("diag-groups-container");
  if (!container) return;
  container.textContent = "";

  const checks = Array.isArray(report.checks) ? report.checks : [];
  const categories =
    Array.isArray(report.categories) && report.categories.length > 0
      ? report.categories
      : DEFAULT_CATEGORIES;

  const grouped = new Map();
  categories.forEach((cat) => grouped.set(cat.id, { label: cat.label, items: [] }));
  checks.forEach((chk) => {
    const catId = chk.category || "runtime_registry";
    if (!grouped.has(catId)) {
      grouped.set(catId, { label: catId.replace(/_/g, " "), items: [] });
    }
    grouped.get(catId).items.push(chk);
  });

  grouped.forEach((group) => {
    if (group.items.length === 0) return;
    const card = document.createElement("div");
    card.className = "diag-group-card";

    const head = document.createElement("div");
    head.className = "diag-group-head";

    const title = document.createElement("h3");
    title.className = "ceremonial-label";
    title.textContent = group.label;

    const gPass = group.items.filter((i) => i.status === "pass").length;
    const gWarn = group.items.filter((i) => i.status === "warn").length;
    const gFail = group.items.filter((i) => i.status === "fail").length;
    const gSkip = group.items.filter((i) => i.status === "skip").length;

    const statParts = [];
    if (gFail > 0) statParts.push(`${gFail} FAIL`);
    if (gWarn > 0) statParts.push(`${gWarn} WARN`);
    if (gFail === 0 && gWarn === 0 && gSkip === 0) {
      statParts.push(`${gPass} / ${group.items.length} PASS`);
    } else {
      if (gPass > 0) statParts.push(`${gPass} PASS`);
      if (gSkip > 0) statParts.push(`${gSkip} SKIP`);
    }
    const statEl = document.createElement("span");
    statEl.className =
      "diag-group-stat mono" + (gFail > 0 ? " text-eclipse" : gWarn > 0 ? " text-brass" : " text-muted");
    statEl.textContent = statParts.join(" · ");

    head.appendChild(title);
    head.appendChild(statEl);
    card.appendChild(head);

    const list = document.createElement("div");
    list.className = "diag-check-list";

    group.items.forEach((chk) => {
      const status = String(chk.status || "fail").toLowerCase();
      const row = document.createElement("div");
      row.className = `diag-check-row is-${status}`;
      row.dataset.checkId = chk.id || "";

      const top = document.createElement("div");
      top.className = "diag-check-top";

      const left = document.createElement("div");
      left.className = "diag-check-left";

      const pill = document.createElement("span");
      pill.className = `diag-pill diag-pill-${status} mono`;
      pill.textContent = status.toUpperCase();

      const name = document.createElement("span");
      name.className = "diag-check-name";
      name.textContent = chk.label || chk.id || "Check";

      left.appendChild(pill);
      left.appendChild(name);

      const msg = document.createElement("span");
      msg.className =
        "diag-check-msg mono" +
        (status === "fail" ? " text-eclipse" : status === "warn" ? " text-brass" : " text-muted");
      msg.textContent = chk.message || "";

      top.appendChild(left);
      top.appendChild(msg);
      row.appendChild(top);

      if (chk.remediation) {
        const remBox = document.createElement("div");
        remBox.className = "diag-remediation-box";

        const copyVal = extractCopyableCommand(chk.remediation);
        const isPureCommand = Boolean(copyVal && copyVal === String(chk.remediation).trim());
        if (isPureCommand) {
          const codeEl = document.createElement("code");
          codeEl.className = "diag-remediation-text mono";
          codeEl.textContent = chk.remediation;
          remBox.appendChild(codeEl);
        } else {
          const proseEl = document.createElement("div");
          proseEl.className = "diag-remediation-prose";
          appendFormattedRemediation(proseEl, chk.remediation);
          remBox.appendChild(proseEl);
        }

        if (copyVal) {
          const copyBtn = document.createElement("button");
          copyBtn.type = "button";
          copyBtn.className = "btn btn-outline-sm mono diag-copy-btn";
          copyBtn.textContent = "Copy";
          copyBtn.addEventListener("click", () => copyCommandText(copyVal, copyBtn));
          remBox.appendChild(copyBtn);
        }
        row.appendChild(remBox);
      }

      list.appendChild(row);
    });

    card.appendChild(list);
    container.appendChild(card);
  });
}

export function initDiagnosticsListeners() {
  const localToggle = $("diag-local-only");
  if (localToggle) {
    localToggle.checked = Boolean(state.diagnosticsLocalOnly);
    localToggle.addEventListener("change", () => {
      setState("diagnosticsLocalOnly", Boolean(localToggle.checked));
      loadDiagnostics({ refresh: false });
    });
  }
  const runBtn = $("btn-run-diagnostics");
  if (runBtn) {
    runBtn.addEventListener("click", () => loadDiagnostics({ refresh: true }));
  }
}
