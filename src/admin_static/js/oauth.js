import { state, $ } from "./state.js";
import { apiFetch, showToast } from "./api.js";
import { loadOverview } from "./overview.js";

export async function loadOAuthState() {
  const res = await apiFetch("/api/oauth/state");
  if (!res.ok || !res.data) return;
  state.oauthState = res.data;
  renderOAuthState(res.data);
}

export function formatRemaining(expiresAt) {
  if (!expiresAt) return "—";
  const diff = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
  if (diff === 0) return "EXPIRED";
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ${diff % 60}s`;
  const hrs = Math.floor(diff / 3600);
  if (hrs < 48) return `${hrs}h ${Math.floor((diff % 3600) / 60)}m`;
  return `${Math.floor(hrs / 24)}d`;
}

export function renderOAuthState(data) {
  const sourceBadge = $("oauth-source-badge");
  const isProxy = data.source === "proxy";
  sourceBadge.textContent = isProxy ? "SOURCE: LIVE PROXY" : "SOURCE: OFFLINE STORE";

  const pending = data.pending || [];
  const clients = data.clients || [];
  const tokens = data.tokens || [];

  $("oauth-pending-count").textContent = `${pending.length} pending`;
  $("oauth-clients-count").textContent = `${clients.length} clients`;
  $("oauth-tokens-count").textContent = `${tokens.length} tokens`;

  // Pending Tarot Covenant cards
  const grid = $("oauth-pending-grid");
  grid.textContent = "";
  if (pending.length === 0) {
    const div = document.createElement("div");
    div.className = "empty-cell mono";
    div.textContent = "No pending OAuth authorization requests.";
    grid.appendChild(div);
  } else {
    pending.forEach((req) => {
      const card = document.createElement("div");
      card.className = "covenant-card";

      const inner = document.createElement("div");
      inner.className = "covenant-inner";

      ["star-tl", "star-tr", "star-bl", "star-br"].forEach((pos) => {
        const star = document.createElement("span");
        star.className = `covenant-star ${pos}`;
        star.textContent = "✦";
        inner.appendChild(star);
      });

      const header = document.createElement("div");
      header.className = "covenant-header";
      const hTitle = document.createElement("h5");
      hTitle.className = "covenant-title";
      hTitle.textContent = "COVENANT";
      const cName = document.createElement("div");
      cName.className = "covenant-client mono";
      cName.textContent = req.client_name || req.client_id;
      header.appendChild(hTitle);
      header.appendChild(cName);

      const meta = document.createElement("div");
      meta.className = "covenant-meta mono";
      const rows = [
        ["Resource", req.resource || "/mcp"],
        ["Client ID", req.client_id],
        ["Scope", req.scope || "—"],
        ["PKCE", req.code_challenge_method || "S256"],
        ["Redirect", req.redirect_host_trusted ? "TRUSTED" : "UNTRUSTED"],
        ["Expires In", formatRemaining(req.expires_at)],
      ];
      rows.forEach(([k, v]) => {
        const kv = document.createElement("div");
        kv.className = "covenant-kv";
        const kl = document.createElement("span");
        kl.className = "covenant-kv-label";
        kl.textContent = k;
        const kvv = document.createElement("span");
        kvv.className = "covenant-kv-val" + (k === "Resource" ? " text-brass" : (k === "Redirect" && v === "UNTRUSTED" ? " text-eclipse" : ""));
        kvv.textContent = v;
        kv.appendChild(kl);
        kv.appendChild(kvv);
        meta.appendChild(kv);
      });

      const actions = document.createElement("div");
      actions.className = "covenant-actions";

      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn-seal-approve";
      approveBtn.textContent = "APPROVE";
      approveBtn.addEventListener("click", () => handlePendingAction(req.request_id, "approve"));

      const denyBtn = document.createElement("button");
      denyBtn.type = "button";
      denyBtn.className = "btn btn-eclipse-sm mono";
      denyBtn.textContent = "Deny";
      denyBtn.addEventListener("click", () => handlePendingAction(req.request_id, "deny"));

      actions.appendChild(approveBtn);
      actions.appendChild(denyBtn);

      inner.appendChild(header);
      inner.appendChild(meta);
      inner.appendChild(actions);
      card.appendChild(inner);
      grid.appendChild(card);
    });
  }

  // Registered Clients
  const cTbody = $("oauth-clients-tbody");
  cTbody.textContent = "";
  if (clients.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "empty-cell";
    td.textContent = "No registered OAuth clients.";
    tr.appendChild(td);
    cTbody.appendChild(tr);
  } else {
    clients.forEach((cli) => {
      const tr = document.createElement("tr");
      const vals = [
        `${cli.client_name || "Unnamed"} (${cli.client_id})`,
        cli.auth_method || "—",
        cli.has_secret ? "CONFIGURED" : "PUBLIC",
        (cli.redirect_uris || []).join(", ") || "—",
      ];
      vals.forEach((v) => {
        const td = document.createElement("td");
        td.textContent = v;
        tr.appendChild(td);
      });
      const actTd = document.createElement("td");
      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-eclipse-sm mono";
      revBtn.textContent = "Revoke Client";
      revBtn.addEventListener("click", () => revokeClient(cli.client_id));
      actTd.appendChild(revBtn);
      tr.appendChild(actTd);
      cTbody.appendChild(tr);
    });
  }

  // Active Tokens
  const tTbody = $("oauth-tokens-tbody");
  tTbody.textContent = "";
  if (tokens.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "empty-cell";
    td.textContent = "No active access or refresh tokens.";
    tr.appendChild(td);
    tTbody.appendChild(tr);
  } else {
    tokens.forEach((tok) => {
      const tr = document.createElement("tr");
      const expiryLabel = tok.non_expiring ? "NON-EXPIRING" : formatRemaining(tok.expires_at);
      const vals = [
        tok.token_preview || "***",
        (tok.type || "").toUpperCase(),
        tok.client_id || "—",
        tok.resource || "/mcp",
        tok.scope || "—",
        expiryLabel,
      ];
      vals.forEach((v, idx) => {
        const td = document.createElement("td");
        if (idx === 5 && tok.non_expiring) {
          const pill = document.createElement("span");
          pill.className = "state-pill is-busy";
          pill.textContent = "NON-EXPIRING";
          td.appendChild(pill);
        } else {
          td.textContent = v;
        }
        tr.appendChild(td);
      });
      const actTd = document.createElement("td");
      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-eclipse-sm mono";
      revBtn.textContent = "Revoke";
      revBtn.addEventListener("click", () => revokeSingleToken(tok.token_id));
      actTd.appendChild(revBtn);
      tr.appendChild(actTd);
      tTbody.appendChild(tr);
    });
  }
}

export async function handlePendingAction(requestId, action) {
  const res = await apiFetch(`/api/oauth/pending/${encodeURIComponent(requestId)}/${action}`, {
    method: "POST",
    body: {},
  });
  if (res.ok && res.data) {
    showToast(`OAuth request ${action === "approve" ? "approved" : "denied"}`);
    const banner = $("oauth-redirect-banner");
    if (action === "approve" && res.data.redirect_url) {
      banner.classList.remove("hidden", "is-error");
      banner.textContent = `Approved Redirect URL: ${res.data.redirect_url}`;
    }
    await Promise.all([loadOAuthState(), loadOverview()]);
  } else {
    showToast((res.data && (res.data.detail || res.data.error)) || `Failed to ${action}`, true);
  }
}

export async function revokeClient(clientId) {
  const res = await apiFetch(`/api/oauth/clients/${encodeURIComponent(clientId)}/revoke`, {
    method: "POST",
    body: {},
  });
  if (res.ok) {
    showToast(`Revoked client ${clientId}`);
    await Promise.all([loadOAuthState(), loadOverview()]);
  } else {
    showToast((res.data && (res.data.detail || res.data.error)) || "Revoke failed", true);
  }
}

export async function revokeSingleToken(tokenId) {
  const res = await apiFetch("/api/oauth/tokens/revoke", {
    method: "POST",
    body: { token_id: tokenId },
  });
  if (res.ok) {
    showToast("Token revoked");
    await Promise.all([loadOAuthState(), loadOverview()]);
  } else {
    showToast((res.data && (res.data.detail || res.data.error)) || "Revoke failed", true);
  }
}

export async function revokeAllTokens() {
  const res = await apiFetch("/api/oauth/tokens/revoke", {
    method: "POST",
    body: { all: true },
  });
  if (res.ok) {
    showToast("All active tokens revoked");
    await Promise.all([loadOAuthState(), loadOverview()]);
  } else {
    showToast((res.data && (res.data.detail || res.data.error)) || "Revoke all failed", true);
  }
}
