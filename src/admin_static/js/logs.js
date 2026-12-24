import { state, $ } from "./state.js";
import { apiFetch } from "./api.js";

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
  }
}

export function renderLogs() {
  const container = $("wire-log-stream");
  container.textContent = "";
  const q = state.logQuery.toLowerCase();
  const filtered = state.logEntries.filter((e) => {
    if (state.logService !== "all" && e.service !== state.logService) return false;
    if (state.logLevel && e.level !== state.logLevel) return false;
    if (q) {
      const text = `${e.service} ${e.level} ${e.message}`.toLowerCase();
      if (!text.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    const div = document.createElement("div");
    div.className = "empty-cell";
    div.textContent = "No matching wire log entries.";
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
