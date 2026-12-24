import { state, $ } from "./state.js";

let unauthorizedHandler = null;
let toastTimer = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = typeof fn === "function" ? fn : null;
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
  const resp = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  let data = null;
  try {
    data = await resp.json();
  } catch (_) {
    data = null;
  }
  if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/session") {
    if (unauthorizedHandler) {
      unauthorizedHandler();
    }
  }
  return { ok: resp.ok, status: resp.status, data };
}

export function showToast(message, isError = false) {
  const el = $("global-toast");
  el.textContent = message;
  el.classList.toggle("is-error", isError);
  el.classList.remove("hidden");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4200);
}
