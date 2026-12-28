export function statusMeta(status) {
  if (status === "ready") {
    return { key: "ready", label: "Ready", pillClass: "is-ready", dotClass: "dot-brass" };
  }
  if (status === "waiting_auth") {
    return { key: "waiting_auth", label: "Waiting for authorization", pillClass: "is-waiting", dotClass: "dot-gold" };
  }
  return { key: "needs_action", label: "Needs attention", pillClass: "is-needs-action", dotClass: "dot-eclipse" };
}

export function formatSecondsLeft(expiresAt, nowMs = Date.now()) {
  const exp = Number(expiresAt);
  if (!exp || !Number.isFinite(exp)) return "";
  const seconds = Math.max(0, Math.floor(exp - nowMs / 1000));
  if (seconds === 0) return "expired";
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
  return `${Math.floor(seconds / 3600)}h`;
}

export function pendingClientLabel(pending) {
  const p = pending && typeof pending === "object" ? pending : {};
  const name = String(p.client_name || "").trim();
  const cid = String(p.client_id || "").trim();
  if (name) return name;
  if (cid) return cid.length > 28 ? `${cid.slice(0, 24)}…` : cid;
  return "Unknown client";
}

export function pendingResourceLabel(pending) {
  const p = pending && typeof pending === "object" ? pending : {};
  return String(p.resource || "/mcp");
}

export function pendingScopeLabel(pending) {
  const p = pending && typeof pending === "object" ? pending : {};
  return String(p.scope || "mcp:read mcp:write");
}

export function hostHintText(home) {
  const h = home && typeof home === "object" ? home : {};
  if (h.public_host_source === "configured" && h.public_host) {
    return `Public HTTPS URL is active: ${h.public_host}`;
  }
  if (h.public_host_source === "tailscale_detected" && h.detected_public_host) {
    return `Detected Tailscale hostname: ${h.detected_public_host}. Click the button below to enable it and sync the OAuth public URL.`;
  }
  return "No public HTTPS URL configured yet; showing the local address. Run src/launch.py to auto-detect Tailscale, or set a hostname in Advanced settings.";
}

export function summarizeToolCounts(servers) {
  const list = Array.isArray(servers) ? servers : [];
  return `${list.length} tools · ${list.filter((s) => s && s.enabled).length} enabled`;
}
