import { state, setState } from "./state.js";

let unauthorizedHandler = null;
let csrfRefreshPromise = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = typeof fn === "function" ? fn : null;
}

async function refreshCsrfToken() {
  if (csrfRefreshPromise) {
    return csrfRefreshPromise;
  }
  csrfRefreshPromise = (async () => {
    let resp;
    try {
      resp = await fetch("/api/auth/session", {
        method: "GET",
        credentials: "same-origin",
      });
    } catch (_) {
      return { ok: false, status: 0, networkError: true, authenticated: false, csrfToken: "" };
    }
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }
    if (resp.status === 401 || !resp.ok || !data || !data.authenticated) {
      if (unauthorizedHandler) {
        unauthorizedHandler();
      }
      return { ok: false, status: resp.status, networkError: false, authenticated: false, csrfToken: "" };
    }
    setState("csrfToken", data.csrf_token || "");
    return { ok: true, status: resp.status, networkError: false, authenticated: true, csrfToken: state.csrfToken };
  })();
  try {
    return await csrfRefreshPromise;
  } finally {
    csrfRefreshPromise = null;
  }
}

function buildApiRequestHeaders(method, path, options) {
  const headers = Object.assign({}, options.headers || {});
  if (method !== "GET" && method !== "HEAD") {
    headers["Content-Type"] = "application/json";
    if (state.csrfToken && path !== "/api/auth/login") {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
  }
  return headers;
}

function shouldRetryCsrf(resp, method, path, options, data) {
  if (resp.status !== 403 || options._csrfRetried) return false;
  if (method === "GET" || method === "HEAD") return false;
  if (path === "/api/auth/login" || path === "/api/auth/session") return false;
  return Boolean(data && data.error === "invalid_csrf_token");
}

async function parseJsonSafe(resp) {
  try {
    return await resp.json();
  } catch (_) {
    return null;
  }
}

export async function apiFetch(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = buildApiRequestHeaders(method, path, options);
  let resp;
  try {
    resp = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch (_) {
    return { ok: false, status: 0, networkError: true, data: null };
  }
  const data = await parseJsonSafe(resp);
  if (shouldRetryCsrf(resp, method, path, options, data)) {
    const refreshed = await refreshCsrfToken();
    if (refreshed.ok && refreshed.csrfToken) {
      return apiFetch(path, Object.assign({}, options, { _csrfRetried: true }));
    }
    return {
      ok: false,
      status: refreshed.networkError ? 0 : (refreshed.status || 403),
      networkError: Boolean(refreshed.networkError),
      data,
    };
  }
  if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/session" && unauthorizedHandler) {
    unauthorizedHandler();
  }
  return { ok: resp.ok, status: resp.status, networkError: false, data };
}

function extractErrorMessages(data) {
  const rawErrors = data && Array.isArray(data.errors) ? data.errors : [];
  return rawErrors
    .map((e) => (e && typeof e === "object" ? (e.message || e.detail || "") : String(e || "")))
    .map((s) => s.trim())
    .filter(Boolean);
}

function resolvePrimaryApiError(primary, hint, errMsgs, res, fallback) {
  if (primary && hint) {
    const p = String(primary).trim();
    const sep = /[.!?]$/.test(p) ? " " : " — ";
    return `${p}${sep}${hint}`;
  }
  if (primary) return String(primary);
  if (errMsgs.length > 0) return errMsgs.join("; ");
  if (hint) return String(hint);
  if (res && res.status) return `${fallback} (HTTP ${res.status})`;
  return fallback;
}

export function formatApiError(res, fallback = "Request failed") {
  const data = res && res.data && typeof res.data === "object" ? res.data : null;
  const primary = data && (data.detail || data.error);
  const hint = data && data.hint;
  const errMsgs = extractErrorMessages(data);
  const retryAfter = data && Number(data.retry_after);
  const retryText = Number.isFinite(retryAfter) && retryAfter > 0 ? `Retry in ${Math.ceil(retryAfter)}s.` : "";

  let base = resolvePrimaryApiError(primary, hint, errMsgs, res, fallback);
  if (errMsgs.length > 0 && primary) {
    const joined = errMsgs.join("; ");
    if (!base.includes(joined)) {
      const sep = /[.!?]$/.test(base.trim()) ? " " : " — ";
      base = `${base.trim()}${sep}${joined}`;
    }
  }
  if (retryText && !/\bretry\b/i.test(base)) {
    base = `${base.trim()} ${retryText}`;
  }
  return base;
}
