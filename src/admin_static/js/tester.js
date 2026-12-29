import { state, $, setState } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { showToast } from "./ui_helpers.js";
import { copyWithDownloadFallback } from "./dom_utils.js";

function copyOrDownload(text, label, fallbackFilename, mimeType = "text/plain;charset=utf-8") {
  return copyWithDownloadFallback(text, `Copied ${label}`, fallbackFilename, mimeType);
}

export function updateTesterEndpointPreview() {
  const iso = (state.overview && state.overview.isolation) || {};
  const bind = state.testTarget === "bridge"
    ? (iso.bridge_bind || "127.0.0.1:8010")
    : (iso.proxy_bind || "127.0.0.1:8020");
  const path = state.selectedServerId === "__aggregate__"
    ? "/mcp"
    : `/mcp/${state.selectedServerId}`;
  const preview = $("tester-endpoint-preview");
  if (preview) preview.textContent = `${bind}${path}`;
}

export function resetTesterServerState() {
  setState("discoveredTools", []);
  setState("testerArgsDirty", false);
  setState("testResult", null);
  setState("selectedStepIdx", 0);
  const countEl = $("tester-tools-count");
  if (countEl) countEl.textContent = "0 tools discovered";
  const sel = $("tester-tool-select");
  if (sel) {
    sel.textContent = "";
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "-- Run Smoke Test to discover tools --";
    sel.appendChild(opt);
    sel.value = "";
  }
  const schemaBox = $("tester-tool-schema");
  if (schemaBox) {
    schemaBox.textContent = "";
    schemaBox.classList.add("hidden");
  }
  const resetBtn = $("btn-reset-tool-args");
  if (resetBtn) resetBtn.classList.add("hidden");
  const argsEl = $("tester-tool-args");
  if (argsEl) argsEl.value = "{}";
  const confirmEl = $("tester-confirm-call");
  if (confirmEl) confirmEl.checked = false;
  const cleanupBadge = $("tester-cleanup-badge");
  if (cleanupBadge) cleanupBadge.classList.add("hidden");
  const stepsList = $("tester-steps-list");
  if (stepsList) {
    stepsList.textContent = "";
    const empty = document.createElement("div");
    empty.className = "empty-cell";
    empty.textContent = 'Click "Run Smoke Test" to execute MCP handshake & cleanup.';
    stepsList.appendChild(empty);
  }
  renderHintBanner("");
  const inspectorBody = $("tester-inspector-body");
  if (inspectorBody) {
    inspectorBody.textContent = "Select a lifecycle step to inspect redacted payloads and headers.";
  }
  const curlBtn = $("btn-copy-curl");
  if (curlBtn) curlBtn.disabled = true;
  const traceBtn = $("btn-copy-trace");
  if (traceBtn) traceBtn.disabled = true;
}

function pickPreferredUnionBranch(branches) {
  if (!Array.isArray(branches) || branches.length === 0) return null;
  const nonNull = branches.find((b) => {
    if (!b || typeof b !== "object") return false;
    if (b.type === "null") return false;
    if (Array.isArray(b.type) && b.type.every((t) => t === "null")) return false;
    return true;
  });
  return nonNull || branches[0];
}

function resolveSchemaDefaultByType(propSchema, depth) {
  const rawType = Array.isArray(propSchema.type)
    ? (propSchema.type.find((t) => t !== "null") || propSchema.type[0])
    : propSchema.type;
  if (rawType === "null") return null;
  if (rawType === "boolean") return false;
  if (rawType === "integer" || rawType === "number") return 0;
  if (rawType === "array") {
    return propSchema.items ? [defaultValueForSchema(propSchema.items, depth + 1)] : [];
  }
  const isImplicitObj = !rawType && ((propSchema.properties && typeof propSchema.properties === "object") || Array.isArray(propSchema.allOf));
  if (rawType === "object" || isImplicitObj) {
    return buildStarterArgsFromSchema(propSchema, depth + 1);
  }
  return "";
}

function defaultValueForSchema(propSchema, depth = 0) {
  if (!propSchema || typeof propSchema !== "object" || depth > 4) return "";
  if (Object.prototype.hasOwnProperty.call(propSchema, "default")) return propSchema.default;
  if (Object.prototype.hasOwnProperty.call(propSchema, "const")) return propSchema.const;
  if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0) return propSchema.enum[0];
  const unionBranches = (Array.isArray(propSchema.anyOf) && propSchema.anyOf.length > 0 && propSchema.anyOf)
    || (Array.isArray(propSchema.oneOf) && propSchema.oneOf.length > 0 && propSchema.oneOf);
  if (unionBranches) {
    return defaultValueForSchema(pickPreferredUnionBranch(unionBranches), depth + 1);
  }
  return resolveSchemaDefaultByType(propSchema, depth);
}

export function buildStarterArgsFromSchema(schema, depth = 0) {
  if (!schema || typeof schema !== "object" || depth > 4) return {};
  if (!schema.properties && Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    return buildStarterArgsFromSchema(pickPreferredUnionBranch(schema.anyOf), depth + 1);
  }
  if (!schema.properties && Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    return buildStarterArgsFromSchema(pickPreferredUnionBranch(schema.oneOf), depth + 1);
  }
  const mergedProps = {};
  const requiredSet = new Set(Array.isArray(schema.required) ? schema.required : []);
  if (Array.isArray(schema.allOf)) {
    schema.allOf.forEach((sub) => {
      if (sub && typeof sub === "object") {
        if (sub.properties && typeof sub.properties === "object") {
          Object.assign(mergedProps, sub.properties);
        }
        if (Array.isArray(sub.required)) {
          sub.required.forEach((r) => requiredSet.add(r));
        }
      }
    });
  }
  if (schema.properties && typeof schema.properties === "object") {
    Object.assign(mergedProps, schema.properties);
  }
  const out = {};
  const keys = Object.keys(mergedProps);
  // Always populate required properties first; if none required, include up to 4 optional keys as a starter.
  const targetKeys = requiredSet.size > 0
    ? keys.filter((k) => requiredSet.has(k))
    : keys.slice(0, 4);
  targetKeys.forEach((k) => {
    out[k] = defaultValueForSchema(mergedProps[k], depth + 1);
  });
  return out;
}

function getSelectedToolObject() {
  const sel = $("tester-tool-select");
  if (!sel || !sel.value) return null;
  return (state.discoveredTools || []).find((t) => t && t.name === sel.value) || null;
}

function buildToolSchemaParamsList(props, propKeys, requiredSet) {
  const list = document.createElement("div");
  list.className = "tester-schema-params";
  propKeys.forEach((key) => {
    const p = props[key] || {};
    const isReq = requiredSet.has(key);
    const row = document.createElement("div");
    row.className = "tester-schema-param";
    const keyEl = document.createElement("code");
    keyEl.textContent = key;
    const typeStr = Array.isArray(p.type) ? p.type.join("|") : (p.type || "any");
    const meta = document.createElement("span");
    meta.className = isReq ? "tester-param-req" : "text-muted";
    meta.textContent = isReq ? `${typeStr} · required` : `${typeStr} · optional`;
    row.appendChild(keyEl);
    row.appendChild(meta);
    if (p.description) {
      const pDesc = document.createElement("span");
      pDesc.className = "tester-param-desc text-muted";
      pDesc.textContent = `— ${p.description}`;
      row.appendChild(pDesc);
    }
    list.appendChild(row);
  });
  return list;
}

export function renderSelectedToolSchema({ forceTemplate = false } = {}) {
  const box = $("tester-tool-schema");
  const argsEl = $("tester-tool-args");
  const resetBtn = $("btn-reset-tool-args");
  const tool = getSelectedToolObject();
  if (!box) return;
  box.textContent = "";

  if (!tool) {
    box.classList.add("hidden");
    if (resetBtn) resetBtn.classList.add("hidden");
    if (argsEl && forceTemplate) {
      argsEl.value = "{}";
      setState("testerArgsDirty", false);
    }
    return;
  }

  const schema = tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : null;
  const props = schema && schema.properties && typeof schema.properties === "object" ? schema.properties : {};
  const propKeys = Object.keys(props);
  const requiredSet = new Set(Array.isArray(schema && schema.required) ? schema.required : []);

  const head = document.createElement("div");
  head.className = "tester-schema-head";
  const title = document.createElement("span");
  title.className = "text-brass";
  title.textContent = `INPUT SCHEMA · ${tool.name}`;
  const count = document.createElement("span");
  count.className = "text-muted";
  count.textContent = propKeys.length === 0
    ? "no parameters"
    : `${propKeys.length} param${propKeys.length === 1 ? "" : "s"} (${requiredSet.size} required)`;
  head.appendChild(title);
  head.appendChild(count);
  box.appendChild(head);

  if (tool.description) {
    const desc = document.createElement("div");
    desc.className = "tester-schema-desc text-muted";
    desc.textContent = tool.description;
    box.appendChild(desc);
  }
  if (propKeys.length > 0) box.appendChild(buildToolSchemaParamsList(props, propKeys, requiredSet));

  box.classList.remove("hidden");
  if (resetBtn) resetBtn.classList.remove("hidden");
  if (argsEl && (forceTemplate || !state.testerArgsDirty)) {
    argsEl.value = JSON.stringify(buildStarterArgsFromSchema(schema), null, 2);
    setState("testerArgsDirty", false);
  }
}

function renderHintBanner(hintText) {
  const banner = $("tester-hint-banner");
  if (!banner) return;
  banner.textContent = "";
  if (!hintText) {
    banner.classList.add("hidden");
    return;
  }
  const title = document.createElement("strong");
  title.className = "tester-hint-title";
  title.textContent = "RECOVERY HINT: ";
  const body = document.createElement("span");
  body.textContent = hintText;
  banner.appendChild(title);
  banner.appendChild(body);
  banner.classList.remove("hidden");
}

export function buildCurlCommandForSelectedStep(
  result = state.testResult,
  stepIdx = state.selectedStepIdx
) {
  const res = result;
  if (!res || !Array.isArray(res.steps) || !res.steps[stepIdx]) return "";
  const step = res.steps[stepIdx];
  const method = step.method || "POST";
  const endpoint = res.endpoint || `http://127.0.0.1:8010${step.path || "/mcp"}`;
  const parts = [`curl -i -X ${method} '${endpoint}'`];
  const hdrs = step.request_headers || {};
  let replacedClosedSession = false;
  Object.keys(hdrs).forEach((k) => {
    const low = k.toLowerCase();
    let val = hdrs[k];
    if (low === "authorization") {
      val = "Bearer <ACCESS_TOKEN>";
    } else if (low === "x-bridge-token") {
      val = "<BRIDGE_TOKEN>";
    } else if (low === "mcp-session-id" && res.session_cleaned === true) {
      val = "<MCP_SESSION_ID>";
      replacedClosedSession = true;
    }
    const safeVal = String(val).replace(/'/g, "'\\''");
    parts.push(`  -H '${k}: ${safeVal}'`);
  });
  if (step.request_body !== null && step.request_body !== undefined) {
    const jsonBody = JSON.stringify(step.request_body).replace(/'/g, "'\\''");
    parts.push(`  -d '${jsonBody}'`);
  }
  const cmd = parts.join(" \\\n");
  if (replacedClosedSession) {
    return (
      "# Note: The test session was closed via DELETE. Run initialize first and replace <MCP_SESSION_ID> with the live Mcp-Session-Id response header.\n" +
      cmd
    );
  }
  return cmd;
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
      const errMsg = formatApiError(res, "Test failed");
      renderHintBanner((res.data && res.data.hint) || errMsg);
      showToast(errMsg, true);
      return;
    }
    setState("testResult", res.data);
    const steps = res.data.steps || [];
    const firstFailIdx = steps.findIndex((s) => !s.ok);
    if (firstFailIdx >= 0) {
      setState("selectedStepIdx", firstFailIdx);
    } else if (withToolCall) {
      const callIdx = steps.findIndex((s) => String(s.step || "").startsWith("tools/call"));
      setState("selectedStepIdx", callIdx >= 0 ? callIdx : 0);
    } else {
      setState("selectedStepIdx", 0);
    }
    renderTestResult(res.data);
    if (res.data.ok) {
      showToast("MCP diagnostic succeeded");
    } else {
      const failStep = firstFailIdx >= 0 ? res.data.steps[firstFailIdx] : null;
      const reason = failStep
        ? `MCP diagnostic failed at ${failStep.step}${failStep.status ? ` (HTTP ${failStep.status})` : ""}`
        : "MCP diagnostic completed with errors";
      showToast(reason, true);
    }
  } finally {
    smokeBtn.disabled = false;
    callBtn.disabled = false;
  }
}

function updateActiveStepSelection() {
  const list = $("tester-steps-list");
  if (!list) return;
  const buttons = list.querySelectorAll(".step-item");
  buttons.forEach((btn, idx) => {
    const isAct = idx === state.selectedStepIdx;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-pressed", isAct ? "true" : "false");
  });
}

export function renderTestResult(result) {
  const tools = Array.isArray(result.tools) ? result.tools : [];
  setState("discoveredTools", tools);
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
  renderSelectedToolSchema({ forceTemplate: sel.value !== prevTool });

  $("tester-cleanup-badge").classList.toggle("hidden", !result.session_cleaned);

  const list = $("tester-steps-list");
  list.textContent = "";
  const steps = result.steps || [];
  steps.forEach((step, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    const isAct = idx === state.selectedStepIdx;
    btn.className = "step-item" + (isAct ? " active" : "");
    btn.setAttribute("aria-pressed", isAct ? "true" : "false");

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
      setState("selectedStepIdx", idx);
      updateActiveStepSelection();
      renderInspector();
    });
    list.appendChild(btn);
  });

  const hasSteps = steps.length > 0;
  const curlBtn = $("btn-copy-curl");
  const traceBtn = $("btn-copy-trace");
  if (curlBtn) curlBtn.disabled = !hasSteps;
  if (traceBtn) traceBtn.disabled = !hasSteps;

  renderInspector();
}

export function renderInspector() {
  const pre = $("tester-inspector-body");
  if (!state.testResult || !state.testResult.steps || !state.testResult.steps[state.selectedStepIdx]) {
    pre.textContent = "Select a lifecycle step to inspect redacted payloads and headers.";
    renderHintBanner("");
    return;
  }
  const step = state.testResult.steps[state.selectedStepIdx];
  const hintText = !step.ok ? (step.hint || state.testResult.hint || "") : (!state.testResult.ok ? (state.testResult.hint || "") : "");
  renderHintBanner(hintText);

  let obj;
  if (state.inspectorTab === "request") {
    obj = { method: step.method, path: step.path, body: step.request_body };
  } else if (state.inspectorTab === "headers") {
    obj = { request_headers: step.request_headers, response_headers: step.response_headers };
  } else {
    obj = step.error ? { error: step.error, status: step.status, hint: step.hint || null } : step.response_body;
  }
  pre.textContent = JSON.stringify(obj, null, 2);
}

export function initTesterListeners() {
  const toolSelect = $("tester-tool-select");
  if (toolSelect) {
    toolSelect.addEventListener("change", () => {
      setState("testerArgsDirty", false);
      renderSelectedToolSchema({ forceTemplate: true });
    });
  }
  const argsEl = $("tester-tool-args");
  if (argsEl) {
    argsEl.addEventListener("input", () => {
      setState("testerArgsDirty", true);
    });
  }
  const resetBtn = $("btn-reset-tool-args");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      setState("testerArgsDirty", false);
      renderSelectedToolSchema({ forceTemplate: true });
      showToast("Reset tool arguments to schema template");
    });
  }
  const curlBtn = $("btn-copy-curl");
  if (curlBtn) {
    curlBtn.addEventListener("click", () => {
      const cmd = buildCurlCommandForSelectedStep();
      if (!cmd) return;
      copyOrDownload(cmd, "curl command (with placeholder tokens)", "mcp-step.sh");
    });
  }
  const traceBtn = $("btn-copy-trace");
  if (traceBtn) {
    traceBtn.addEventListener("click", () => {
      if (!state.testResult) return;
      const jsonText = JSON.stringify(state.testResult, null, 2);
      copyOrDownload(jsonText, "redacted MCP trace", "mcp-redacted-trace.json", "application/json;charset=utf-8");
    });
  }
}
