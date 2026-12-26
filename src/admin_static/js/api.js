import { state, $, setState } from "./state.js";

let unauthorizedHandler = null;
let csrfRefreshPromise = null;
let toastTimer = null;
let toastHideTimer = null;
let toastPaused = false;
let toastControlsInitialized = false;
let escapeStackInitialized = false;
const escapeHandlers = new Map();
const TOAST_DURATION_MS = 4200;

function ensureEscapeStack() {
  if (escapeStackInitialized) return;
  escapeStackInitialized = true;
  document.addEventListener("keydown", (evt) => {
    if (evt.key !== "Escape" || evt.defaultPrevented) return;
    const ordered = Array.from(escapeHandlers.values()).sort((a, b) => b.priority - a.priority);
    for (const entry of ordered) {
      if (entry.handler(evt) === true) {
        evt.preventDefault();
        return;
      }
    }
  });
}

export function registerEscapeHandler(id, priority, handler) {
  if (!id || typeof handler !== "function") return;
  ensureEscapeStack();
  escapeHandlers.set(id, { id, priority: Number(priority) || 0, handler });
}

export function updateTabBarOverflow() {
  const wrap = $("tab-bar-wrap");
  const bar = $("admin-tab-bar");
  if (!wrap || !bar) return;
  const maxScroll = Math.max(0, bar.scrollWidth - bar.clientWidth);
  wrap.classList.toggle("has-overflow-left", bar.scrollLeft > 4);
  wrap.classList.toggle("has-overflow-right", maxScroll > 4 && bar.scrollLeft < maxScroll - 4);
}

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter((el) => {
    if (el.hasAttribute("inert") || el.closest("[inert]")) return false;
    if (el.closest(".hidden")) return false;
    return el.offsetParent !== null || el === document.activeElement;
  });
}

export function createFocusTrap(container) {
  let active = false;
  const onKeydown = (evt) => {
    if (!active || evt.key !== "Tab" || !container) return;
    const focusables = getFocusableElements(container);
    if (focusables.length === 0) {
      evt.preventDefault();
      container.focus();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const current = document.activeElement;
    if (evt.shiftKey) {
      if (current === first || current === container || !container.contains(current)) {
        evt.preventDefault();
        last.focus();
      }
    } else if (current === last || !container.contains(current)) {
      evt.preventDefault();
      first.focus();
    }
  };
  return {
    activate() {
      if (active) return;
      active = true;
      document.addEventListener("keydown", onKeydown);
    },
    deactivate() {
      if (!active) return;
      active = false;
      document.removeEventListener("keydown", onKeydown);
    },
  };
}

export function initRovingTablist(container, { onActivate, tabSelector = '[role="tab"]' } = {}) {
  if (!container || container.dataset.rovingInit === "1") return;
  container.dataset.rovingInit = "1";
  container.addEventListener("keydown", (evt) => {
    const target = evt.target && evt.target.closest ? evt.target.closest(tabSelector) : null;
    if (!target || !container.contains(target)) return;
    const tabs = Array.from(container.querySelectorAll(tabSelector)).filter((el) => !el.disabled);
    if (tabs.length === 0) return;
    const idx = tabs.indexOf(target);
    if (idx < 0) return;
    let nextIdx = null;
    if (evt.key === "ArrowRight") {
      nextIdx = (idx + 1) % tabs.length;
    } else if (evt.key === "ArrowLeft") {
      nextIdx = (idx - 1 + tabs.length) % tabs.length;
    } else if (evt.key === "Home") {
      nextIdx = 0;
    } else if (evt.key === "End") {
      nextIdx = tabs.length - 1;
    }
    if (nextIdx === null) return;
    evt.preventDefault();
    const nextTab = tabs[nextIdx];
    tabs.forEach((t, i) => {
      const isSel = i === nextIdx;
      t.setAttribute("aria-selected", isSel ? "true" : "false");
      t.setAttribute("tabindex", isSel ? "0" : "-1");
    });
    nextTab.focus();
    if (typeof onActivate === "function") {
      onActivate(nextTab);
    }
  });
}

export function reconcileKeyedRows(tbody, items, { getKey, createRow, updateRow, onRemove } = {}) {
  if (!tbody) return;
  const existing = new Map();
  Array.from(tbody.children).forEach((child) => {
    const key = child.dataset ? child.dataset.rowKey : undefined;
    if (key !== undefined) {
      existing.set(key, child);
    } else {
      if (typeof onRemove === "function") onRemove(child);
      child.remove();
    }
  });

  const activeKeys = new Set();
  items.forEach((item, idx) => {
    const key = String(getKey(item, idx));
    activeKeys.add(key);
    let tr = existing.get(key);
    if (!tr) {
      tr = createRow(item, idx);
      tr.dataset.rowKey = key;
    }
    if (typeof updateRow === "function") {
      updateRow(tr, item, idx);
    }
    const refNode = tbody.children[idx] || null;
    if (tr !== refNode) {
      tbody.insertBefore(tr, refNode);
    }
  });

  existing.forEach((tr, key) => {
    if (!activeKeys.has(key)) {
      if (typeof onRemove === "function") onRemove(tr);
      tr.remove();
    }
  });
}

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
  if (primary && hint) {
    const p = String(primary).trim();
    const sep = /[.!?]$/.test(p) ? " " : " — ";
    return `${p}${sep}${hint}`;
  }
  if (primary) {
    return String(primary);
  }
  if (hint) {
    return String(hint);
  }
  if (res && res.status) {
    return `${fallback} (HTTP ${res.status})`;
  }
  return fallback;
}

export function setBannerState(el, message = "") {
  if (!el) return;
  el.textContent = message;
  el.classList.toggle("hidden", !message);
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
  registerEscapeHandler("toast", 100, () => {
    if (el && el.classList.contains("is-visible")) {
      dismissToast();
      return true;
    }
    return false;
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
