import { showToast } from "./api.js";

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
