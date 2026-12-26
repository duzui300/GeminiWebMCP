import { state, $ } from "./state.js";

export function computeLunarPhase(epochSeconds) {
  const KNOWN_NEW_MOON_EPOCH = 947182440; // 2000-01-06T18:14:00Z
  const SYNODIC_MONTH_SEC = 2551442.861; // 29.53058867 days
  const ts = typeof epochSeconds === "number" && epochSeconds > 0
    ? epochSeconds
    : Math.floor(Date.now() / 1000);
  const raw = (((ts - KNOWN_NEW_MOON_EPOCH) % SYNODIC_MONTH_SEC) + SYNODIC_MONTH_SEC) % SYNODIC_MONTH_SEC;
  const phase = raw / SYNODIC_MONTH_SEC; // 0 = new, 0.5 = full
  const illumination = 0.5 * (1 - Math.cos(2 * Math.PI * phase));
  const illumPct = Math.round(illumination * 100);

  let name = "NEW MOON";
  if (phase < 0.03 || phase >= 0.97) name = "NEW MOON";
  else if (phase < 0.22) name = "WAXING CRESCENT";
  else if (phase < 0.28) name = "FIRST QUARTER";
  else if (phase < 0.47) name = "WAXING GIBBOUS";
  else if (phase < 0.53) name = "FULL MOON";
  else if (phase < 0.72) name = "WANING GIBBOUS";
  else if (phase < 0.78) name = "LAST QUARTER";
  else name = "WANING CRESCENT";

  // Pure SVG lit-disc path centered at (18, 18), r=12 (zero inline styles)
  const r = 12;
  let pathD = "";
  if (illumination >= 0.98) {
    pathD = "M 18 6 A 12 12 0 1 1 18 30 A 12 12 0 1 1 18 6 Z";
  } else if (illumination > 0.02) {
    const rx = Math.max(0.4, Math.abs(Math.cos(2 * Math.PI * phase)) * r).toFixed(2);
    if (phase < 0.5) {
      const termSweep = phase < 0.25 ? 0 : 1;
      pathD = `M 18 6 A 12 12 0 0 1 18 30 A ${rx} 12 0 0 ${termSweep} 18 6 Z`;
    } else {
      const termSweep = phase < 0.75 ? 0 : 1;
      pathD = `M 18 6 A 12 12 0 0 0 18 30 A ${rx} 12 0 0 ${termSweep} 18 6 Z`;
    }
  }

  return { phase, illumPct, name, pathD };
}

export function renderCelestialAlmanac(ov) {
  if (!ov || !$("almanac-panel")) return;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const epochSec = typeof ov.epoch === "number" && ov.epoch > 0
    ? ov.epoch
    : Math.floor(Date.now() / 1000);

  // 1. Live Lunar Phase Medallion & UTC Stamp
  const lunar = computeLunarPhase(epochSec);
  const litEl = $("almanac-lunar-lit");
  if (litEl) {
    litEl.setAttribute("d", lunar.pathD);
    litEl.setAttribute("fill", lunar.illumPct > 2 ? "#D4AF37" : "none");
  }
  const phaseLabel = $("almanac-phase-label");
  if (phaseLabel) {
    phaseLabel.textContent = `${lunar.name} · ${lunar.illumPct}%`;
  }
  const siderealBadge = $("almanac-sidereal-badge");
  if (siderealBadge) {
    const dt = new Date(epochSec * 1000);
    const hh = String(dt.getUTCHours()).padStart(2, "0");
    const mm = String(dt.getUTCMinutes()).padStart(2, "0");
    siderealBadge.textContent = `UTC ${hh}:${mm}`;
  }

  // 2. Row 1: Active Route & Isolation Sigil
  const routeVal = $("almanac-route-value");
  const isoBadge = $("almanac-isolation-badge");
  const routeSigil = $("almanac-route-sigil");
  const isAgg = state.selectedServerId === "__aggregate__";
  const matchedBundle = (ov.bundles || []).find((b) => b.id === state.selectedServerId);
  const configuredSrv = (ov.servers || []).find((s) => s.id === state.selectedServerId);
  const fullSrv = state.serversData && Array.isArray(state.serversData.servers)
    ? state.serversData.servers.find((s) => s.id === state.selectedServerId)
    : null;

  if (routeVal) {
    routeVal.textContent = isAgg ? "/mcp (agg)" : `/mcp/${state.selectedServerId}`;
  }
  let modeLabel = "SHARED";
  if (isAgg) {
    modeLabel = "AGGREGATED";
  } else if (matchedBundle) {
    modeLabel = "BUNDLE";
  } else {
    const rawIso = (configuredSrv && configuredSrv.session_isolation)
      || (fullSrv && (fullSrv.session_isolation || fullSrv.isolation))
      || "shared";
    modeLabel = String(rawIso).toUpperCase();
  }
  if (isoBadge) {
    isoBadge.textContent = modeLabel;
    isoBadge.classList.toggle("is-brass", Boolean(iso.bridge_reachable));
    isoBadge.classList.toggle("is-eclipse", !iso.bridge_reachable);
  }
  if (routeSigil) {
    routeSigil.classList.toggle("is-brass", Boolean(iso.bridge_reachable));
    routeSigil.classList.toggle("is-eclipse", !iso.bridge_reachable);
  }

  // 3. Row 2: OAuth Covenant Posture & Pure SVG Meter Bar
  const clients = Number(oauth.clients_count || 0);
  const tokens = Number(oauth.tokens_count || 0);
  const pending = Number(oauth.pending_count || 0);
  const oauthSummary = $("almanac-oauth-summary");
  if (oauthSummary) {
    oauthSummary.textContent = `${clients} CLIENTS · ${tokens} TOKENS · ${pending} PENDING`;
  }
  const covenantSigil = $("almanac-covenant-sigil");
  if (covenantSigil) {
    covenantSigil.classList.toggle("is-brass", Boolean(iso.proxy_reachable));
    covenantSigil.classList.toggle("is-eclipse", !iso.proxy_reachable);
  }
  const meterFill = $("almanac-meter-fill");
  if (meterFill) {
    const maxMeterW = 219;
    if (!iso.proxy_reachable) {
      meterFill.setAttribute("width", String(maxMeterW));
      meterFill.setAttribute("fill", "#DC2626");
    } else {
      const activityScore = clients * 18 + tokens * 22 + pending * 40;
      const fillW = Math.min(maxMeterW, Math.max(18, activityScore));
      meterFill.setAttribute("width", String(fillW));
      meterFill.setAttribute("fill", pending > 0 ? "#F2CA50" : "#D4AF37");
    }
  }

  // 4. Row 3: Loopback Seal & Gateway Conduit
  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgePort = (iso.bridge_bind || "127.0.0.1:8010").split(":").pop();
  const conduitPorts = $("almanac-conduit-ports");
  if (conduitPorts) {
    conduitPorts.textContent = `${proxyPort} → ${bridgePort}`;
  }
  const bothOk = Boolean(iso.proxy_reachable && iso.bridge_reachable);
  const bothDown = Boolean(!iso.proxy_reachable && !iso.bridge_reachable);
  const conduitState = $("almanac-conduit-state");
  if (conduitState) {
    conduitState.textContent = bothOk ? "SEALED" : (bothDown ? "ECLIPSE" : "DEGRADED");
    conduitState.classList.toggle("is-brass", bothOk);
    conduitState.classList.toggle("is-eclipse", !bothOk);
  }
  const conduitSigil = $("almanac-conduit-sigil");
  if (conduitSigil) {
    conduitSigil.classList.toggle("is-brass", bothOk);
    conduitSigil.classList.toggle("is-eclipse", !bothOk);
  }
}

