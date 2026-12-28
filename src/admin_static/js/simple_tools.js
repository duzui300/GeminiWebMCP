import { apiFetch } from "./api.js";
import { prefersReducedMotion } from "./dom_utils.js";
import { clearNode, makeEl } from "./simple_dom.js";
import { summarizeToolCounts } from "./simple_logic.js";

export function renderSimpleTools(servers) {
  const listEl = document.getElementById("simple-tools-list");
  const countEl = document.getElementById("simple-tools-count");
  if (countEl) countEl.textContent = summarizeToolCounts(servers);
  if (!listEl) return;
  clearNode(listEl);
  const list = Array.isArray(servers) ? servers : [];
  if (list.length === 0) {
    listEl.appendChild(makeEl("div", "empty-cell mono", "No tools yet. Paste an npx / uvx command or MCP JSON above to add one."));
    return;
  }
  list.forEach((tool) => listEl.appendChild(buildToolCard(tool)));
}

function buildToolCard(tool) {
  const sid = String(tool.id || "");
  const card = makeEl("article", `simple-tool-card is-${tool.status || "idle"}`);
  card.dataset.serverId = sid;
  const main = makeEl("div", "simple-tool-main");
  const titleRow = makeEl("div", "simple-tool-title-row");
  titleRow.appendChild(makeEl("h4", "simple-tool-name ceremonial", tool.name || sid));
  if (tool.is_default) titleRow.appendChild(makeEl("span", "badge-tag mono", "Default"));
  titleRow.appendChild(makeEl("span", `simple-tool-status mono is-${tool.status || "idle"}`, tool.status_label || ""));
  main.appendChild(titleRow);
  if (tool.description) {
    main.appendChild(makeEl("p", "simple-tool-desc", tool.description));
  }
  const meta = [];
  if (tool.command_name) meta.push(`Command ${tool.command_name}`);
  if (Array.isArray(tool.missing_env) && tool.missing_env.length > 0) {
    meta.push(`Missing keys ${tool.missing_env.join(", ")}`);
  }
  if (meta.length > 0) main.appendChild(makeEl("div", "simple-tool-meta mono", meta.join(" · ")));
  if (tool.status === "error") {
    const detail = makeEl("div", "simple-tool-detail hidden mono", tool.issue || "Failed to start. Click Test connection to see details.");
    detail.dataset.role = "detail";
    main.appendChild(detail);
  }
  if (tool.status === "needs_key" && Array.isArray(tool.missing_env) && tool.missing_env.length > 0) {
    main.appendChild(buildKeyForm(tool));
  }
  card.appendChild(main);

  const side = makeEl("div", "simple-tool-side");
  const toggle = makeEl("button", `simple-switch mono ${tool.enabled ? "is-on" : "is-off"}`, tool.enabled ? "Enabled" : "Disabled");
  toggle.type = "button";
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-checked", tool.enabled ? "true" : "false");
  toggle.dataset.simpleToolAction = "toggle";
  toggle.dataset.serverId = sid;
  toggle.dataset.enabled = tool.enabled ? "1" : "0";
  side.appendChild(toggle);
  if (tool.status === "error") {
    const reasonBtn = makeEl("button", "btn btn-outline-sm mono", "View reason");
    reasonBtn.type = "button";
    reasonBtn.dataset.simpleToolAction = "toggle-detail";
    reasonBtn.dataset.serverId = sid;
    side.appendChild(reasonBtn);
  }
  card.appendChild(side);
  return card;
}

function buildKeyForm(tool) {
  const form = makeEl("div", "simple-key-form");
  (tool.missing_env || []).forEach((key) => {
    const inputId = `simple-key-${tool.id}-${key}`;
    const label = makeEl("label", "field-label mono", `Fill ${key}`);
    label.htmlFor = inputId;
    const input = makeEl("input", "input-sm mono simple-key-input");
    input.id = inputId;
    input.type = "password";
    input.autocomplete = "off";
    input.placeholder = `Paste ${key}`;
    input.dataset.envKey = key;
    input.dataset.serverId = tool.id;
    form.appendChild(label);
    form.appendChild(input);
  });
  const save = makeEl("button", "btn btn-brass-sm ceremonial", "Save key");
  save.type = "button";
  save.dataset.simpleToolAction = "save-key";
  save.dataset.serverId = tool.id;
  form.appendChild(save);
  return form;
}

export async function toggleSimpleTool(serverId, enabled) {
  return apiFetch(`/api/servers/${encodeURIComponent(serverId)}`, {
    method: "PUT",
    body: { enabled: Boolean(enabled), is_edit: true },
  });
}

export async function saveSimpleToolKeys(tool, values) {
  const envMap = {};
  const keys = Array.isArray(tool && tool.env_keys) ? tool.env_keys : Object.keys(values);
  keys.forEach((key) => {
    envMap[key] = "••••••••";
  });
  Object.entries(values).forEach(([key, val]) => {
    if (String(val || "").trim()) envMap[key] = String(val).trim();
  });
  return apiFetch(`/api/servers/${encodeURIComponent(tool.id)}`, {
    method: "PUT",
    body: { env: envMap, is_edit: true },
  });
}

export function focusSimpleToolKey(serverId, envKey = "") {
  const listEl = document.getElementById("simple-tools-list");
  if (!listEl) return false;
  const card = listEl.querySelector(`.simple-tool-card[data-server-id="${serverId}"]`);
  if (!card) return false;
  const inputs = Array.from(card.querySelectorAll(".simple-key-input"));
  const target = envKey ? inputs.find((el) => el.dataset.envKey === envKey) : inputs[0];
  if (target) {
    if (typeof card.scrollIntoView === "function") {
      card.scrollIntoView({ block: "center", behavior: prefersReducedMotion() ? "auto" : "smooth" });
    }
    if (typeof target.focus === "function") target.focus();
    return true;
  }
  const detail = card.querySelector("[data-role='detail']");
  if (detail) detail.classList.remove("hidden");
  return false;
}
