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
 * Copy text to clipboard with toast feedback and optional success/failure handlers.
 */
export function copyTextWithToast(
  text,
  label = "",
  { onSuccess = null, onFailure = null } = {}
) {
  const msg = label ? `Copied ${label}` : `Copied ${text}`;
  const handleSuccess = typeof onSuccess === "function" ? onSuccess : () => showToast(msg);
  const handleFailure = typeof onFailure === "function" ? onFailure : () => showToast(text);

  if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text).then(handleSuccess, handleFailure);
  }
  handleFailure();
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

