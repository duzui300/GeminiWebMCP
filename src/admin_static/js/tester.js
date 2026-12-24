import { state, $ } from "./state.js";
import { apiFetch, showToast } from "./api.js";

export function updateTesterEndpointPreview() {
  const iso = (state.overview && state.overview.isolation) || {};
  const bind = state.testTarget === "bridge"
    ? (iso.bridge_bind || "127.0.0.1:8010")
    : (iso.proxy_bind || "127.0.0.1:8020");
  const path = state.selectedServerId === "__aggregate__"
    ? "/mcp"
    : `/mcp/${state.selectedServerId}`;
  $("tester-endpoint-preview").textContent = `${bind}${path}`;
}

export async function runEndpointTest(withToolCall) {
  const payload = {
    server_id: state.selectedServerId === "__aggregate__" ? "" : state.selectedServerId,
    target: state.testTarget,
    protocol_version: $("tester-protocol").value.trim() || "2025-03-26",
    accept: $("tester-accept").value,
  };

  if (withToolCall) {
    const toolName = $("tester-tool-select").value.trim();
    if (!toolName) {
      showToast("Select a discovered tool first", true);
      return;
    }
    if (!$("tester-confirm-call").checked) {
      showToast("Check the confirmation box before calling tools/call", true);
      return;
    }
    let parsedArgs = {};
    try {
      parsedArgs = JSON.parse($("tester-tool-args").value || "{}");
    } catch (e) {
      showToast(`Invalid JSON arguments: ${e.message}`, true);
      return;
    }
    payload.tool_name = toolName;
    payload.tool_args = parsedArgs;
    payload.confirm_tool_call = true;
  }

  const smokeBtn = $("btn-run-smoke");
  const callBtn = $("btn-run-tool-call");
  smokeBtn.disabled = true;
  callBtn.disabled = true;
  try {
    const res = await apiFetch("/api/mcp-test/run", { method: "POST", body: payload });
    if (!res.ok || !res.data) {
      showToast((res.data && (res.data.detail || res.data.error)) || `Test failed (HTTP ${res.status})`, true);
      return;
    }
    state.testResult = res.data;
    state.selectedStepIdx = 0;
    renderTestResult(res.data);
    showToast(res.data.ok ? "MCP diagnostic succeeded" : "MCP diagnostic completed with errors", !res.data.ok);
  } finally {
    smokeBtn.disabled = false;
    callBtn.disabled = false;
  }
}

export function renderTestResult(result) {
  const tools = result.tools || [];
  $("tester-tools-count").textContent = `${tools.length} tools discovered`;
  const sel = $("tester-tool-select");
  const prevTool = sel.value;
  sel.textContent = "";
  if (tools.length === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "-- No tools discovered --";
    sel.appendChild(opt);
  } else {
    tools.forEach((t) => {
      const opt = document.createElement("option");
      opt.value = t.name || "";
      opt.textContent = t.name + (t.description ? ` — ${t.description.slice(0, 60)}` : "");
      sel.appendChild(opt);
    });
    if (prevTool && tools.some((t) => t.name === prevTool)) {
      sel.value = prevTool;
    }
  }

  $("tester-cleanup-badge").classList.toggle("hidden", !result.session_cleaned);

  const list = $("tester-steps-list");
  list.textContent = "";
  const steps = result.steps || [];
  steps.forEach((step, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "step-item" + (idx === state.selectedStepIdx ? " active" : "");

    const left = document.createElement("span");
    const badge = document.createElement("span");
    badge.className = "state-pill " + (step.ok ? "is-busy" : "is-error");
    badge.textContent = step.ok ? `${step.status || "OK"}` : `${step.status || "ERR"}`;
    const nameSpan = document.createElement("span");
    nameSpan.textContent = ` ${step.step}`;
    left.appendChild(badge);
    left.appendChild(nameSpan);

    const latency = document.createElement("span");
    latency.className = "text-muted";
    latency.textContent = `${Number(step.latency_ms || 0).toFixed(1)}ms`;

    btn.appendChild(left);
    btn.appendChild(latency);
    btn.addEventListener("click", () => {
      state.selectedStepIdx = idx;
      renderTestResult(state.testResult);
    });
    list.appendChild(btn);
  });

  renderInspector();
}

export function renderInspector() {
  const pre = $("tester-inspector-body");
  if (!state.testResult || !state.testResult.steps || !state.testResult.steps[state.selectedStepIdx]) {
    pre.textContent = "Select a lifecycle step to inspect redacted payloads and headers.";
    return;
  }
  const step = state.testResult.steps[state.selectedStepIdx];
  let obj;
  if (state.inspectorTab === "request") {
    obj = { method: step.method, path: step.path, body: step.request_body };
  } else if (state.inspectorTab === "headers") {
    obj = { request_headers: step.request_headers, response_headers: step.response_headers };
  } else {
    obj = step.error ? { error: step.error, status: step.status } : step.response_body;
  }
  pre.textContent = JSON.stringify(obj, null, 2);
}
