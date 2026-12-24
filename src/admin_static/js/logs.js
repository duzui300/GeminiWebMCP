import { state, $ } from "./state.js";
import { apiFetch, showToast } from "./api.js";

let logsTabActivator = null;

export function setLogsTabActivator(fn) {
  logsTabActivator = typeof fn === "function" ? fn : null;
}

function downloadBlobFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function loadLogs() {
  const params = new URLSearchParams({
    bridge_after: String(state.bridgeAfter),
    proxy_after: String(state.proxyAfter),
    limit: "150",
    service: "all",
  });
  const res = await apiFetch(`/api/logs?${params.toString()}`);
  if (!res.ok || !res.data) return;
  if (typeof res.data.bridge_next_seq === "number") {
    state.bridgeAfter = Math.max(state.bridgeAfter, res.data.bridge_next_seq);
  }
  if (typeof res.data.proxy_next_seq === "number") {
    state.proxyAfter = Math.max(state.proxyAfter, res.data.proxy_next_seq);
  }
  if (Array.isArray(res.data.entries) && res.data.entries.length > 0) {
    state.logEntries = state.logEntries.concat(res.data.entries);
    if (state.logEntries.length > 400) {
      state.logEntries = state.logEntries.slice(-400);
    }
    renderLogs();
  } else if (state.logEntries.length === 0) {
    renderLogs();
  }
}

export function getFilteredLogs() {
  const q = (state.logQuery || "").toLowerCase();
  return state.logEntries.filter((e) => {
    if (state.logService !== "all" && e.service !== state.logService) return false;
    if (state.logLevel && e.level !== state.logLevel) return false;
    if (q) {
      const text = `${e.service} ${e.level} ${e.message}`.toLowerCase();
      if (!text.includes(q)) return false;
    }
    return true;
  });
}

export function renderLogs() {
  const container = $("wire-log-stream");
  if (!container) return;
  container.textContent = "";
  const filtered = getFilteredLogs();

  if (filtered.length === 0) {
    const div = document.createElement("div");
    div.className = "empty-cell";
    const bridgeDown = state.overview && state.overview.isolation && !state.overview.isolation.bridge_reachable;
    if (bridgeDown && state.logEntries.length === 0) {
      div.textContent =
        "Bridge is unreachable — start it with `python3 src/bridge.py` or open Readiness & Doctor to inspect service health.";
    } else {
      div.textContent = "No matching wire log entries.";
    }
    container.appendChild(div);
    return;
  }

  filtered.forEach((e) => {
    const row = document.createElement("div");
    const isErr = e.level === "ERROR" || e.level === "ERR";
    row.className = "log-row" + (isErr ? " is-error" : "");

    const ts = document.createElement("span");
    ts.className = "log-ts";
    ts.textContent = (e.ts || "").replace("T", " ").replace("Z", "");

    const svc = document.createElement("span");
    svc.className = "log-svc " + (e.service === "bridge" ? "log-svc-bridge" : "log-svc-proxy");
    svc.textContent = `[${(e.service || "sys").toUpperCase()}:${e.level || "INFO"}]`;

    const msg = document.createElement("span");
    msg.className = "log-msg";
    msg.textContent = e.message || "";

    row.appendChild(ts);
    row.appendChild(svc);
    row.appendChild(msg);
    container.appendChild(row);
  });
  container.scrollTop = container.scrollHeight;
}

export function jumpToFaultLogs(slotNum, pid) {
  if (state.activeTab !== "workers" && logsTabActivator) {
    logsTabActivator("workers");
  }
  state.logService = "bridge";
  state.logLevel = "ERROR";

  // Pre-fill query with PID or slot only when matching bridge ERROR entries exist;
  // otherwise show all bridge ERROR entries so the operator never lands on an empty pane.
  const bridgeErrs = state.logEntries.filter(
    (e) => e.service === "bridge" && (e.level === "ERROR" || e.level === "ERR")
  );
  let nextQuery = "";
  if (pid && bridgeErrs.some((e) => String(e.message || "").includes(String(pid)))) {
    nextQuery = String(pid);
  } else if (slotNum !== null && slotNum !== undefined) {
    const slotCandidates = [`worker[${slotNum}]`, `worker=${slotNum}`, `slot ${slotNum}`];
    const matched = slotCandidates.find((cand) => {
      const needle = cand.toLowerCase();
      return bridgeErrs.some((e) => String(e.message || "").toLowerCase().includes(needle));
    });
    if (matched) {
      nextQuery = matched;
    }
  }
  state.logQuery = nextQuery;

  document.querySelectorAll("[data-log-service]").forEach((b) => {
    const isAct = b.dataset.logService === "bridge";
    b.classList.toggle("active", isAct);
    b.setAttribute("aria-pressed", isAct ? "true" : "false");
  });
  const levelSel = $("log-level-filter");
  if (levelSel) levelSel.value = "ERROR";
  const searchInput = $("log-search-input");
  if (searchInput) searchInput.value = nextQuery;

  renderLogs();

  const stream = $("wire-log-stream");
  if (stream) {
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    stream.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
  }
  const slotTag = slotNum !== null && slotNum !== undefined
    ? `SLOT_${String(slotNum).padStart(2, "0")}`
    : "faulted worker";
  showToast(`Filtered Wire Log to Bridge · ERROR for ${slotTag}`);
}

export function copyVisibleLogs() {
  const filtered = getFilteredLogs();
  if (filtered.length === 0) {
    showToast("No visible wire log entries to copy", true);
    return;
  }
  const text = filtered
    .map((e) => `${e.ts || ""} [${(e.service || "sys").toUpperCase()}:${e.level || "INFO"}] ${e.message || ""}`)
    .join("\n");

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(
      () => showToast(`Copied ${filtered.length} redacted log line${filtered.length === 1 ? "" : "s"}`),
      () => {
        downloadBlobFile("astrolabe-wire-logs.txt", text, "text/plain;charset=utf-8");
        showToast("Clipboard unavailable — downloaded astrolabe-wire-logs.txt");
      }
    );
  } else {
    downloadBlobFile("astrolabe-wire-logs.txt", text, "text/plain;charset=utf-8");
    showToast("Clipboard unavailable — downloaded astrolabe-wire-logs.txt");
  }
}

export async function exportDiagnosticsBundle() {
  const btn = $("btn-export-diagnostics");
  if (btn) btn.disabled = true;
  try {
    let diag = state.diagnosticsData;
    if (!diag) {
      const res = await apiFetch("/api/diagnostics?local_only=1");
      if (res.ok && res.data) {
        diag = res.data;
        state.diagnosticsData = diag;
      }
    }
    const bundle = {
      exported_at: new Date().toISOString(),
      overview: state.overview || null,
      diagnostics: diag || null,
      last_mcp_test: state.testResult || null,
      log_filters: {
        service: state.logService,
        level: state.logLevel || "ALL",
        query: state.logQuery || "",
      },
      visible_logs: getFilteredLogs(),
    };
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const filename = `astrolabe-diagnostics-${stamp}.json`;
    downloadBlobFile(filename, JSON.stringify(bundle, null, 2), "application/json;charset=utf-8");
    showToast(`Exported ${filename}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function initLogsListeners() {
  const copyBtn = $("btn-copy-logs");
  if (copyBtn) {
    copyBtn.addEventListener("click", copyVisibleLogs);
  }
  const exportBtn = $("btn-export-diagnostics");
  if (exportBtn) {
    exportBtn.addEventListener("click", exportDiagnosticsBundle);
  }
}
