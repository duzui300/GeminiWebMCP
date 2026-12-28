import { showToast } from "./ui_helpers.js";

/**
 * Trigger a browser download for a generated text/JSON blob.
 * Zero inline styles and safe under strict CSP (default-src 'self').
 */
export function downloadBlobFile(filename, content, mimeType = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Return true when the user has requested reduced motion.
 */
export function prefersReducedMotion() {
  return Boolean(
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

function tryExecCommandCopy(text) {
  if (
    typeof document === "undefined" ||
    typeof document.execCommand !== "function" ||
    !document.body ||
    typeof document.createElement !== "function"
  ) {
    return false;
  }
  const ta = document.createElement("textarea");
  ta.className = "sr-only";
  ta.setAttribute("readonly", "");
  ta.setAttribute("aria-hidden", "true");
  ta.value = String(text);
  document.body.appendChild(ta);
  let ok = false;
  try {
    if (typeof ta.select === "function") ta.select();
    if (typeof ta.setSelectionRange === "function") ta.setSelectionRange(0, ta.value.length);
    ok = Boolean(document.execCommand("copy"));
  } catch (_) {
    ok = false;
  } finally {
    if (typeof ta.remove === "function") ta.remove();
  }
  return ok;
}

/**
 * Copy text to clipboard with execCommand fallback and clean toast feedback.
 */
export function copyTextWithToast(
  text,
  label = "",
  { onSuccess = null, onFailure = null } = {}
) {
  const msg = label ? `Copied ${label}` : `Copied ${text}`;
  const failMsg = label
    ? `Unable to copy ${label} — copy manually`
    : "Unable to copy to clipboard — copy manually";
  const handleSuccess = typeof onSuccess === "function" ? onSuccess : () => showToast(msg);
  const handleFailure = typeof onFailure === "function" ? onFailure : () => showToast(failMsg, true);
  const fallbackCopy = () => {
    if (tryExecCommandCopy(text)) {
      handleSuccess();
    } else {
      handleFailure();
    }
  };

  if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text).then(handleSuccess, fallbackCopy);
  }
  fallbackCopy();
  return Promise.resolve();
}

/**
 * Copy text to clipboard; if clipboard is unavailable or rejects, download as a file fallback.
 */
export function copyWithDownloadFallback(
  text,
  successMsg,
  fallbackFilename,
  mimeType = "text/plain;charset=utf-8"
) {
  const fallback = () => {
    downloadBlobFile(fallbackFilename, text, mimeType);
    showToast(`Clipboard unavailable — downloaded ${fallbackFilename}`);
  };
  return copyTextWithToast(text, "", {
    onSuccess: () => showToast(successMsg),
    onFailure: fallback,
  });
}

/**
 * Return the preferred primary endpoint URL for a server or virtual bundle,
 * preferring dedicated subdomain_url over shared-host public/local URLs.
 */
export function getPrimaryEndpointUrl(target) {
  if (!target) return "";
  return target.subdomain_url || target.public_url || target.local_url || target.endpoint_path || "";
}

/**
 * Return true when `url` is a shared-host URL (i.e. does not equal a non-empty target.subdomain_url).
 */
export function isSharedHostUrl(target, url) {
  const subUrl = (target && target.subdomain_url) ? String(target.subdomain_url) : "";
  return !(subUrl && url === subUrl);
}

