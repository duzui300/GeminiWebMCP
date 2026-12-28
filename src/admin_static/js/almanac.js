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

function toggleBrassEclipse(el, isBrass) {
  if (!el) return;
  el.classList.toggle("is-brass", Boolean(isBrass));
  el.classList.toggle("is-eclipse", !isBrass);
}

function renderAlmanacLunar(epochSec) {
  const lunar = computeLunarPhase(epochSec);
  const litEl = $("almanac-lunar-lit");
  if (litEl) {
    litEl.setAttribute("d", lunar.pathD);
    litEl.setAttribute("fill", lunar.illumPct > 2 ? "#D4AF37" : "none");
  }
  const phaseLabel = $("almanac-phase-label");
  if (phaseLabel) phaseLabel.textContent = `${lunar.name} · ${lunar.illumPct}%`;
  const siderealBadge = $("almanac-sidereal-badge");
  if (siderealBadge) {
    const dt = new Date(epochSec * 1000);
    const hh = String(dt.getUTCHours()).padStart(2, "0");
    const mm = String(dt.getUTCMinutes()).padStart(2, "0");
    siderealBadge.textContent = `UTC ${hh}:${mm}`;
  }
}

function resolveAlmanacRouteMode(ov) {
  const isAgg = state.selectedServerId === "__aggregate__";
  if (isAgg) return { routeText: "/mcp (agg)", modeLabel: "AGGREGATED" };
  const routeText = `/mcp/${state.selectedServerId}`;
  if ((ov.bundles || []).some((b) => b.id === state.selectedServerId)) {
    return { routeText, modeLabel: "BUNDLE" };
  }
  const configuredSrv = (ov.servers || []).find((s) => s.id === state.selectedServerId);
  const fullSrv = state.serversData && Array.isArray(state.serversData.servers)
    ? state.serversData.servers.find((s) => s.id === state.selectedServerId)
    : null;
  const rawIso = (configuredSrv && configuredSrv.session_isolation)
    || (fullSrv && (fullSrv.session_isolation || fullSrv.isolation))
    || "shared";
  return { routeText, modeLabel: String(rawIso).toUpperCase() };
}

function renderAlmanacRouteAndOAuth(ov, iso, oauth) {
  const { routeText, modeLabel } = resolveAlmanacRouteMode(ov);
  const routeVal = $("almanac-route-value");
  if (routeVal) routeVal.textContent = routeText;
  const isoBadge = $("almanac-isolation-badge");
  if (isoBadge) isoBadge.textContent = modeLabel;
  toggleBrassEclipse(isoBadge, iso.bridge_reachable);
  toggleBrassEclipse($("almanac-route-sigil"), iso.bridge_reachable);

  const clients = Number(oauth.clients_count || 0);
  const tokens = Number(oauth.tokens_count || 0);
  const pending = Number(oauth.pending_count || 0);
  const oauthSummary = $("almanac-oauth-summary");
  if (oauthSummary) oauthSummary.textContent = `${clients} CLIENTS · ${tokens} TOKENS · ${pending} PENDING`;
  toggleBrassEclipse($("almanac-covenant-sigil"), iso.proxy_reachable);

  const meterFill = $("almanac-meter-fill");
  if (!meterFill) return;
  const maxMeterW = 219;
  if (!iso.proxy_reachable) {
    meterFill.setAttribute("width", String(maxMeterW));
    meterFill.setAttribute("fill", "#DC2626");
  } else {
    const fillW = Math.min(maxMeterW, Math.max(18, clients * 18 + tokens * 22 + pending * 40));
    meterFill.setAttribute("width", String(fillW));
    meterFill.setAttribute("fill", pending > 0 ? "#F2CA50" : "#D4AF37");
  }
}

function renderAlmanacConduit(iso) {
  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgePort = (iso.bridge_bind || "127.0.0.1:8010").split(":").pop();
  const conduitPorts = $("almanac-conduit-ports");
  if (conduitPorts) conduitPorts.textContent = `${proxyPort} → ${bridgePort}`;
  const bothOk = Boolean(iso.proxy_reachable && iso.bridge_reachable);
  const bothDown = Boolean(!iso.proxy_reachable && !iso.bridge_reachable);
  const conduitState = $("almanac-conduit-state");
  if (conduitState) conduitState.textContent = bothOk ? "SEALED" : (bothDown ? "ECLIPSE" : "DEGRADED");
  toggleBrassEclipse(conduitState, bothOk);
  toggleBrassEclipse($("almanac-conduit-sigil"), bothOk);
}

export function renderCelestialAlmanac(ov) {
  if (!ov || !$("almanac-panel")) return;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const epochSec = typeof ov.epoch === "number" && ov.epoch > 0
    ? ov.epoch
    : Math.floor(Date.now() / 1000);
  renderAlmanacLunar(epochSec);
  renderAlmanacRouteAndOAuth(ov, iso, oauth);
  renderAlmanacConduit(iso);
}

