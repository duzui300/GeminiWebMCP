import { state, $, MASKED_PLACEHOLDER } from "./state.js";
import { apiFetch } from "./api.js";

export const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const HOST_ALIAS_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export const RESERVED_IDS = new Set([
  ".", "..", ".well-known", "well-known", "healthz", "oauth", "mcp",
  "approve", "register", "authorize", "token", "admin", "metrics", "status",
]);

let preflightDebounceTimer = null;

export const FIELD_MAP = {
  id: { input: "srv-id", err: "err-srv-id" },
  command: { input: "srv-command", err: "err-srv-command", warn: "warn-srv-command" },
  args: { input: "srv-args", err: "err-srv-args" },
  cwd: { input: "srv-cwd", err: "err-srv-cwd", warn: "warn-srv-cwd" },
  description: { input: "srv-description", err: "err-srv-description" },
  pool_size: { input: "srv-pool-size", err: "err-srv-pool-size" },
  "pool.pool_size": { input: "srv-pool-size", err: "err-srv-pool-size" },
  idle_ttl: { input: "srv-idle-ttl", err: "err-srv-idle-ttl" },
  "pool.idle_ttl": { input: "srv-idle-ttl", err: "err-srv-idle-ttl" },
  host_alias: { input: "srv-host-alias", err: "err-srv-host-alias" },
  session_isolation: { input: "srv-session-isolation", err: "err-srv-session-isolation" },
  "pool.isolation": { input: "srv-session-isolation", err: "err-srv-session-isolation" },
  tool_prefix: { input: "srv-tool-prefix", err: "err-srv-tool-prefix" },
  "tools.prefix": { input: "srv-tool-prefix", err: "err-srv-tool-prefix" },
  include_tools: { input: "srv-include-tools", err: "err-srv-include-tools" },
  "tools.allow": { input: "srv-include-tools", err: "err-srv-include-tools" },
  exclude_tools: { input: "srv-exclude-tools", err: "err-srv-exclude-tools" },
  "tools.deny": { input: "srv-exclude-tools", err: "err-srv-exclude-tools" },
  scopes: { input: "srv-scopes", err: "err-srv-scopes" },
  "auth.scopes": { input: "srv-scopes", err: "err-srv-scopes" },
};

export function clearFieldErrors() {
  Object.values(FIELD_MAP).forEach(({ input, err }) => {
    const inp = $(input);
    const errEl = $(err);
    if (inp) {
      inp.classList.remove("is-invalid");
      inp.removeAttribute("aria-invalid");
    }
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
  });
  const summary = $("server-form-error-summary");
  if (summary) {
    summary.textContent = "";
    summary.classList.add("hidden");
  }
}

export function clearPreflightWarnings() {
  ["warn-srv-command", "warn-srv-cwd", "warn-srv-env"].forEach((id) => {
    const el = $(id);
    if (el) {
      el.textContent = "";
      el.classList.add("hidden");
    }
  });
}

export function setFieldError(field, message) {
  const entry = FIELD_MAP[field];
  if (!entry) return false;
  const inp = $(entry.input);
  const errEl = $(entry.err);
  if (inp) {
    inp.classList.add("is-invalid");
    inp.setAttribute("aria-invalid", "true");
  }
  if (errEl) {
    errEl.textContent = message;
    errEl.classList.remove("hidden");
  }
  return true;
}

export function renderFormErrors(errors, fallbackDetail = "") {
  clearFieldErrors();
  const list = Array.isArray(errors) ? errors : [];
  const summaryLines = [];
  list.forEach((e) => {
    const msg = (e && e.message) ? String(e.message) : String(e);
    const field = e && e.field ? String(e.field) : "";
    setFieldError(field, msg);
    summaryLines.push(msg);
  });
  if (summaryLines.length === 0 && fallbackDetail) {
    summaryLines.push(fallbackDetail);
  }
  const summary = $("server-form-error-summary");
  if (summary && summaryLines.length > 0) {
    summary.textContent = "";
    summaryLines.forEach((line) => {
      const div = document.createElement("div");
      div.textContent = line;
      summary.appendChild(div);
    });
    summary.classList.remove("hidden");
  }
}

export function renderPreflightWarnings(warnings) {
  clearPreflightWarnings();
  if (!Array.isArray(warnings) || warnings.length === 0) return;
  const envMsgs = [];
  warnings.forEach((w) => {
    if (!w || !w.field) return;
    if (w.field === "command") {
      const el = $("warn-srv-command");
      if (el) {
        el.textContent = w.message;
        el.classList.remove("hidden");
      }
    } else if (w.field === "cwd") {
      const el = $("warn-srv-cwd");
      if (el) {
        el.textContent = w.message;
        el.classList.remove("hidden");
      }
    } else if (w.field.startsWith("env.")) {
      envMsgs.push(w.message);
    }
  });
  if (envMsgs.length > 0) {
    const el = $("warn-srv-env");
    if (el) {
      el.textContent = envMsgs.join(" · ");
      el.classList.remove("hidden");
    }
  }
}

export function collectServerFormPayload() {
  const id = $("srv-id").value.trim();
  const command = $("srv-command").value.trim();
  const args = $("srv-args").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const cwd = $("srv-cwd").value.trim() || null;
  const description = $("srv-description").value.trim();
  const rawPoolSize = $("srv-pool-size").value.trim();
  const rawIdleTtl = $("srv-idle-ttl").value.trim();
  const pool_size = rawPoolSize === "" ? 8 : Number(rawPoolSize);
  const idle_ttl = rawIdleTtl === "" ? 0 : Number(rawIdleTtl);
  const host_alias = $("srv-host-alias").value.trim() || null;
  const session_isolation = $("srv-session-isolation").value || "shared";
  const recycle_on_close = $("srv-recycle-on-close").checked;
  const tool_prefix = $("srv-tool-prefix").value.trim() || null;
  const include_tools = $("srv-include-tools").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const exclude_tools = $("srv-exclude-tools").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const rawScopes = $("srv-scopes") ? $("srv-scopes").value.trim() : "";
  const scopes = rawScopes ? rawScopes.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) : [];
  const enabled = $("srv-enabled").checked;
  const is_default = $("srv-default").checked;

  const env_entries = [];
  $("env-rows").querySelectorAll(".env-row").forEach((row) => {
    const k = row.querySelector(".env-key-input").value.trim();
    const v = row.querySelector(".env-val-input").value;
    if (!k) return;
    const origKey = (row.dataset.originalKey || "").trim();
    const keep = row.dataset.maskedExisting === "1" && v === MASKED_PLACEHOLDER;
    const entry = { key: k, value: v, keep };
    if (keep && origKey && origKey !== k) {
      entry.original_key = origKey;
    }
    env_entries.push(entry);
  });

  const payload = {
    id,
    command,
    args,
    cwd,
    description,
    pool_size,
    idle_ttl,
    host_alias,
    session_isolation,
    recycle_on_close,
    tool_prefix,
    include_tools,
    exclude_tools,
    scopes,
    enabled,
    is_default,
    env_entries,
    is_edit: Boolean(state.editingServerId),
  };
  return payload;
}

export function validateServerFormClientSide(payload) {
  const errs = [];
  if (!state.editingServerId) {
    if (!payload.id) {
      errs.push({ field: "id", message: "Server ID is required" });
    } else if (RESERVED_IDS.has(payload.id.toLowerCase())) {
      errs.push({ field: "id", message: `'${payload.id}' is a reserved path segment` });
    } else if (!SLUG_RE.test(payload.id)) {
      errs.push({ field: "id", message: "Invalid slug: use lowercase letters, digits, hyphens, or underscores" });
    }
  }
  if (!payload.command) {
    errs.push({ field: "command", message: "Command is required" });
  }
  if (!Number.isInteger(payload.pool_size) || payload.pool_size < 1) {
    errs.push({ field: "pool_size", message: "Pool size must be an integer >= 1" });
  }
  if (!Number.isFinite(payload.idle_ttl) || payload.idle_ttl < 0) {
    errs.push({ field: "idle_ttl", message: "Idle TTL must be a number >= 0" });
  }
  if (payload.host_alias) {
    const low = payload.host_alias.toLowerCase();
    if (!HOST_ALIAS_RE.test(low)) {
      errs.push({ field: "host_alias", message: "Host alias must be a lowercase RFC 1123 DNS label" });
    } else if (RESERVED_IDS.has(low)) {
      errs.push({ field: "host_alias", message: `'${low}' is a reserved identifier` });
    }
  }
  return errs;
}

export function scheduleServerPreflight() {
  if (preflightDebounceTimer) clearTimeout(preflightDebounceTimer);
  preflightDebounceTimer = setTimeout(async () => {
    const payload = collectServerFormPayload();
    if (!payload.command && !payload.cwd) {
      clearPreflightWarnings();
      return;
    }
    const res = await apiFetch("/api/servers/validate", { method: "POST", body: payload });
    if (res.ok && res.data) {
      renderPreflightWarnings(res.data.warnings || []);
    }
  }, 350);
}

