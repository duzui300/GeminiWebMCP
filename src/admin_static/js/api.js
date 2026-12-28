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

export async function apiFetch(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = Object.assign({}, options.headers || {});
  if (method !== "GET" && method !== "HEAD") {
    headers["Content-Type"] = "application/json";
    if (state.csrfToken && path !== "/api/auth/login") {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
  }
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
  let data = null;
  try {
    data = await resp.json();
  } catch (_) {
    data = null;
  }
  if (
    resp.status === 403 &&
    !options._csrfRetried &&
    method !== "GET" &&
    method !== "HEAD" &&
    path !== "/api/auth/login" &&
    path !== "/api/auth/session" &&
    data &&
    data.error === "invalid_csrf_token"
  ) {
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
  if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/session") {
    if (unauthorizedHandler) {
      unauthorizedHandler();
    }
  }
  return { ok: resp.ok, status: resp.status, networkError: false, data };
}

export function formatApiError(res, fallback = "Request failed") {
  const data = res && res.data && typeof res.data === "object" ? res.data : null;
  const primary = data && (data.detail || data.error);
  const hint = data && data.hint;
  const rawErrors = data && Array.isArray(data.errors) ? data.errors : [];
  const errMsgs = rawErrors
    .map((e) => (e && typeof e === "object" ? (e.message || e.detail || "") : String(e || "")))
    .map((s) => s.trim())
    .filter(Boolean);
  const retryAfter = data && Number(data.retry_after);
  const retryText = Number.isFinite(retryAfter) && retryAfter > 0
    ? `Retry in ${Math.ceil(retryAfter)}s.`
    : "";

  let base = "";
  if (primary && hint) {
    const p = String(primary).trim();
    const sep = /[.!?]$/.test(p) ? " " : " — ";
    base = `${p}${sep}${hint}`;
  } else if (primary) {
    base = String(primary);
  } else if (errMsgs.length > 0) {
    base = errMsgs.join("; ");
  } else if (hint) {
    base = String(hint);
  } else if (res && res.status) {
    base = `${fallback} (HTTP ${res.status})`;
  } else {
    base = fallback;
  }

  if (errMsgs.length > 0 && primary) {
    const joined = errMsgs.join("; ");
    if (!base.includes(joined)) {
      const sep = /[.!?]$/.test(base.trim()) ? " " : " — ";
      base = `${base.trim()}${sep}${joined}`;
    }
  }
  if (retryText && !/\bretry\b/i.test(base)) {
    const sep = /[.!?]$/.test(base.trim()) ? " " : " ";
    base = `${base.trim()}${sep}${retryText}`;
  }
  return base;
}
