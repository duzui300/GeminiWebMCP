import { apiFetch } from "./api.js";
import { prefersReducedMotion } from "./dom_utils.js";
import { makeEl } from "./simple_dom.js";
import { summarizeToolCounts } from "./simple_logic.js";
import { reconcileKeyedRows } from "./ui_helpers.js";

export function renderSimpleTools(servers) {
  const listEl = document.getElementById("simple-tools-list");
  const countEl = document.getElementById("simple-tools-count");
  if (countEl) countEl.textContent = summarizeToolCounts(servers);
  if (!listEl) return;
  const list = Array.isArray(servers) ? servers : [];
  if (list.length === 0) {
    const existingEmpty = listEl.querySelector('[data-role="empty"]');
    if (listEl.children.length === 1 && existingEmpty) return;
    reconcileKeyedRows(listEl, []);
    const empty = makeEl("div", "empty-cell mono", "No tools yet. Paste an npx / uvx command or MCP JSON above to add one.");
    empty.dataset.role = "empty";
    listEl.appendChild(empty);
    return;
  }
  reconcileKeyedRows(listEl, list, {
    getKey: (tool) => String(tool && tool.id ? tool.id : ""),
    createRow: buildToolCard,
    updateRow: updateToolCard,
  });
}

function buildToolCard(tool) {
  const sid = String(tool.id || "");
  const card = makeEl("article", `simple-tool-card is-${tool.status || "idle"}`);
  card.dataset.serverId = sid;

  const main = makeEl("div", "simple-tool-main");
  main.dataset.role = "main";
  const titleRow = makeEl("div", "simple-tool-title-row");
  titleRow.dataset.role = "title-row";
  const nameEl = makeEl("h4", "simple-tool-name ceremonial", tool.name || sid);
  nameEl.dataset.role = "name";
  const statusEl = makeEl("span", `simple-tool-status mono is-${tool.status || "idle"}`, tool.status_label || "");
  statusEl.dataset.role = "status";
  titleRow.appendChild(nameEl);
  titleRow.appendChild(statusEl);
  main.appendChild(titleRow);
  card.appendChild(main);

  const side = makeEl("div", "simple-tool-side");
  side.dataset.role = "side";
  const toggle = makeEl("button", "simple-switch mono is-off", "Disabled");
  toggle.type = "button";
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-checked", "false");
  toggle.dataset.simpleToolAction = "toggle";
  toggle.dataset.serverId = sid;
  toggle.dataset.enabled = "0";
  side.appendChild(toggle);
  card.appendChild(side);
  return card;
}

function updateToolCard(card, tool) {
  const sid = String(tool.id || "");
  const status = tool.status || "idle";
  card.className = `simple-tool-card is-${status}`;
  card.dataset.serverId = sid;

  const main = card.querySelector('[data-role="main"]');
  const titleRow = main ? main.querySelector('[data-role="title-row"]') : null;
  if (titleRow) {
    const nameEl = titleRow.querySelector('[data-role="name"]');
    const statusEl = titleRow.querySelector('[data-role="status"]');
    if (nameEl) nameEl.textContent = tool.name || sid;
    syncDefaultBadge(titleRow, statusEl, Boolean(tool.is_default));
    if (statusEl) {
      statusEl.className = `simple-tool-status mono is-${status}`;
      statusEl.textContent = tool.status_label || "";
    }
  }
  if (main) {
    syncToolDescription(main, tool.description || "");
    syncToolMeta(main, formatToolMeta(tool));
    syncToolDetail(main, status === "error", tool.issue || "Failed to start. Click Test connection to see details.");
    const missingEnv = status === "needs_key" && Array.isArray(tool.missing_env) ? tool.missing_env : [];
    syncKeyForm(main, sid, missingEnv);
  }
  const side = card.querySelector('[data-role="side"]');
  if (side) {
    syncToolSide(side, sid, Boolean(tool.enabled), status === "error");
  }
}

function syncDefaultBadge(titleRow, statusEl, isDefault) {
  let badge = titleRow.querySelector('[data-role="default-badge"]');
  if (isDefault) {
    if (!badge) {
      badge = makeEl("span", "badge-tag mono", "Default");
      badge.dataset.role = "default-badge";
      titleRow.insertBefore(badge, statusEl || null);
    }
  } else if (badge) {
    badge.remove();
  }
}

function formatToolMeta(tool) {
  const meta = [];
  if (tool.command_name) meta.push(`Command ${tool.command_name}`);
  if (Array.isArray(tool.missing_env) && tool.missing_env.length > 0) {
    meta.push(`Missing keys ${tool.missing_env.join(", ")}`);
  }
  return meta.join(" · ");
}

function findNextSibling(parent, roles) {
  for (const role of roles) {
    const found = parent.querySelector(`[data-role="${role}"]`);
    if (found) return found;
  }
  return null;
}

function syncToolDescription(main, description) {
  let descEl = main.querySelector('[data-role="desc"]');
  if (description) {
    if (!descEl) {
      descEl = makeEl("p", "simple-tool-desc", description);
      descEl.dataset.role = "desc";
      main.insertBefore(descEl, findNextSibling(main, ["meta", "detail", "key-form"]));
    } else if (descEl.textContent !== description) {
      descEl.textContent = description;
    }
  } else if (descEl) {
    descEl.remove();
  }
}

function syncToolMeta(main, metaText) {
  let metaEl = main.querySelector('[data-role="meta"]');
  if (metaText) {
    if (!metaEl) {
      metaEl = makeEl("div", "simple-tool-meta mono", metaText);
      metaEl.dataset.role = "meta";
      main.insertBefore(metaEl, findNextSibling(main, ["detail", "key-form"]));
    } else if (metaEl.textContent !== metaText) {
      metaEl.textContent = metaText;
    }
  } else if (metaEl) {
    metaEl.remove();
  }
}

function syncToolDetail(main, isError, issueText) {
  let detail = main.querySelector('[data-role="detail"]');
  if (isError) {
    if (!detail) {
      detail = makeEl("div", "simple-tool-detail hidden mono", issueText);
      detail.dataset.role = "detail";
      main.insertBefore(detail, findNextSibling(main, ["key-form"]));
    } else if (detail.textContent !== issueText) {
      detail.textContent = issueText;
    }
  } else if (detail) {
    detail.remove();
  }
}

function syncKeyForm(main, sid, missingEnv) {
  let form = main.querySelector('[data-role="key-form"]');
  if (missingEnv.length === 0) {
    if (form) form.remove();
    return;
  }
  if (!form) {
    form = makeEl("div", "simple-key-form");
    form.dataset.role = "key-form";
    main.appendChild(form);
  }
  const existingLabels = new Map();
  const existingInputs = new Map();
  let saveBtn = null;
  Array.from(form.children).forEach((child) => {
    if (child.dataset && child.dataset.envKeyLabel) {
      existingLabels.set(child.dataset.envKeyLabel, child);
    } else if (child.dataset && child.dataset.envKey) {
      existingInputs.set(child.dataset.envKey, child);
    } else if (child.dataset && child.dataset.simpleToolAction === "save-key") {
      saveBtn = child;
    }
  });
  const activeKeys = new Set(missingEnv);
  existingLabels.forEach((el, key) => {
    if (!activeKeys.has(key)) el.remove();
  });
  existingInputs.forEach((el, key) => {
    if (!activeKeys.has(key)) el.remove();
  });
  if (!saveBtn) {
    saveBtn = makeEl("button", "btn btn-brass-sm ceremonial", "Save key");
    saveBtn.type = "button";
    saveBtn.dataset.simpleToolAction = "save-key";
    form.appendChild(saveBtn);
  }
  saveBtn.dataset.serverId = sid;
  saveBtn.disabled = false;

  let pos = 0;
  missingEnv.forEach((key) => {
    const inputId = `simple-key-${sid}-${key}`;
    let label = existingLabels.get(key);
    if (!label) {
      label = makeEl("label", "field-label mono", `Fill ${key}`);
      label.dataset.envKeyLabel = key;
    }
    label.htmlFor = inputId;
    if (form.children[pos] !== label) {
      form.insertBefore(label, form.children[pos] || saveBtn);
    }
    pos += 1;

    let input = existingInputs.get(key);
    if (!input) {
      input = makeEl("input", "input-sm mono simple-key-input");
      input.type = "password";
      input.autocomplete = "off";
      input.placeholder = `Paste ${key}`;
      input.dataset.envKey = key;
    }
    input.id = inputId;
    input.dataset.serverId = sid;
    if (form.children[pos] !== input) {
      form.insertBefore(input, form.children[pos] || saveBtn);
    }
    pos += 1;
  });
  if (form.children[pos] !== saveBtn) {
    form.appendChild(saveBtn);
  }
}

function syncToolSide(side, sid, enabled, isError) {
  const toggle = side.querySelector('[data-simple-tool-action="toggle"]');
  if (toggle) {
    toggle.className = `simple-switch mono ${enabled ? "is-on" : "is-off"}`;
    toggle.textContent = enabled ? "Enabled" : "Disabled";
    toggle.setAttribute("aria-checked", enabled ? "true" : "false");
    toggle.dataset.serverId = sid;
    toggle.dataset.enabled = enabled ? "1" : "0";
    toggle.disabled = false;
  }
  let reasonBtn = side.querySelector('[data-simple-tool-action="toggle-detail"]');
  if (isError) {
    if (!reasonBtn) {
      reasonBtn = makeEl("button", "btn btn-outline-sm mono", "View reason");
      reasonBtn.type = "button";
      reasonBtn.dataset.simpleToolAction = "toggle-detail";
      side.appendChild(reasonBtn);
    }
    reasonBtn.dataset.serverId = sid;
  } else if (reasonBtn) {
    reasonBtn.remove();
  }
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
