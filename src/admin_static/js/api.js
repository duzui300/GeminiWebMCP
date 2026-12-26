import { state, $ } from "./state.js";

let unauthorizedHandler = null;
let csrfRefreshPromise = null;
let toastTimer = null;
let toastHideTimer = null;
let toastPaused = false;
let toastControlsInitialized = false;
const TOAST_DURATION_MS = 4200;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = typeof fn === "function" ? fn : null;
}

export function announceStatus(message) {
  const region = $("sr-status-region");
  if (!region) return;
  region.textContent = "";
  window.requestAnimationFrame(() => {
    region.textContent = message;
  });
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
    state.csrfToken = data.csrf_token || "";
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

function scheduleToastDismiss() {
  if (toastTimer) clearTimeout(toastTimer);
  if (toastPaused) return;
  toastTimer = setTimeout(() => {
    dismissToast();
  }, TOAST_DURATION_MS);
}

export function dismissToast() {
  const el = $("global-toast");
  if (!el) return;
  if (toastTimer) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  if (toastHideTimer) {
    clearTimeout(toastHideTimer);
    toastHideTimer = null;
  }
  el.classList.remove("is-visible");
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced) {
    el.classList.add("hidden");
  } else {
    toastHideTimer = setTimeout(() => {
      if (!el.classList.contains("is-visible")) {
        el.classList.add("hidden");
      }
    }, 200);
  }
}

export function initToastControls() {
  if (toastControlsInitialized) return;
  toastControlsInitialized = true;
  const el = $("global-toast");
  const closeBtn = $("global-toast-close");
  if (closeBtn) {
    closeBtn.addEventListener("click", () => dismissToast());
  }
  if (el) {
    el.addEventListener("mouseenter", () => {
      toastPaused = true;
      if (toastTimer) {
        clearTimeout(toastTimer);
        toastTimer = null;
      }
    });
    el.addEventListener("mouseleave", () => {
      toastPaused = false;
      if (el.classList.contains("is-visible")) {
        scheduleToastDismiss();
      }
    });
    el.addEventListener("focusin", () => {
      toastPaused = true;
      if (toastTimer) {
        clearTimeout(toastTimer);
        toastTimer = null;
      }
    });
    el.addEventListener("focusout", (evt) => {
      if (!el.contains(evt.relatedTarget)) {
        toastPaused = false;
        if (el.classList.contains("is-visible")) {
          scheduleToastDismiss();
        }
      }
    });
  }
  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape" && el && el.classList.contains("is-visible")) {
      dismissToast();
    }
  });
}

export function showToast(message, isError = false) {
  initToastControls();
  const el = $("global-toast");
  if (!el) return;
  const msgEl = $("global-toast-msg");
  if (msgEl) {
    msgEl.textContent = message;
  } else {
    el.textContent = message;
  }
  el.classList.toggle("is-error", Boolean(isError));
  if (toastHideTimer) {
    clearTimeout(toastHideTimer);
    toastHideTimer = null;
  }
  el.classList.remove("hidden");
  // Trigger transition cleanly
  void el.offsetWidth;
  el.classList.add("is-visible");
  toastPaused = false;
  scheduleToastDismiss();
}

const armedTimers = new WeakMap();

export function disarmButton(button) {
  if (!button) return;
  const entry = armedTimers.get(button);
  if (entry) {
    clearTimeout(entry.timer);
    button.removeEventListener("blur", entry.onBlur);
    button.removeEventListener("keydown", entry.onKeydown);
    armedTimers.delete(button);
  }
  if (button.dataset.armed === "1") {
    delete button.dataset.armed;
    button.classList.remove("btn-armed-confirm");
    if (button.dataset.origLabel !== undefined) {
      button.textContent = button.dataset.origLabel;
    }
  }
}

export async function armOrConfirmAction(
  button,
  {
    confirmLabel = "Confirm?",
    busyLabel = "Working...",
    announceText = "Click again to confirm destructive action, or press Escape to cancel.",
    timeoutMs = 5000,
    onConfirm,
  } = {}
) {
  if (!button || button.disabled) return;
  if (button.dataset.armed !== "1") {
    button.dataset.origLabel = button.textContent || "";
    button.dataset.armed = "1";
    button.textContent = confirmLabel;
    button.classList.add("btn-armed-confirm");
    announceStatus(announceText);

    const onBlur = () => disarmButton(button);
    const onKeydown = (evt) => {
      if (evt.key === "Escape") {
        evt.stopPropagation();
        disarmButton(button);
        announceStatus("Confirmation cancelled.");
      }
    };
    const timer = setTimeout(() => disarmButton(button), timeoutMs);
    armedTimers.set(button, { timer, onBlur, onKeydown });
    button.addEventListener("blur", onBlur);
    button.addEventListener("keydown", onKeydown);
    return;
  }

  const origLabel = button.dataset.origLabel || button.textContent || "";
  disarmButton(button);
  button.disabled = true;
  button.textContent = busyLabel;
  try {
    if (typeof onConfirm === "function") {
      await onConfirm();
    }
  } finally {
    button.disabled = false;
    if (button.isConnected) {
      button.textContent = origLabel;
    }
  }
}
