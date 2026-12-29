import { state, $, setState } from "./state.js";
import { apiFetch } from "./api.js";
import { clearNode, makeEl } from "./simple_dom.js";

export async function fetchSimpleHealth() {
  return apiFetch("/api/health-check");
}

export async function requestSimpleRepair(action) {
  return apiFetch("/api/health-check/repair", {
    method: "POST",
    body: { action },
  });
}

export function setSimpleHealthLoading(loading) {
  setState("simpleHealthLoading", Boolean(loading));
  const btn = $("simple-test-btn");
  if (btn) {
    btn.disabled = Boolean(loading);
    btn.textContent = loading ? "Checking…" : "Test connection";
  }
  const summary = $("simple-health-summary");
  if (summary && loading) summary.textContent = "Checking local processes, public HTTPS, OAuth, and every MCP tool…";
}

export function renderSimpleHealthError(message) {
  const summary = $("simple-health-summary");
  if (summary) summary.textContent = "Health check incomplete";
  const results = $("simple-health-results");
  if (!results) return;
  clearNode(results);
  const banner = makeEl("div", "banner is-error mono", message || "Test connection failed. Please try again.");
  banner.setAttribute("role", "alert");
  results.appendChild(banner);
}

function buildHealthChecksGrid(checks) {
  const checkGrid = makeEl("div", "simple-health-checks");
  checks.forEach((check) => {
    const row = makeEl("div", `simple-health-check ${check.ok ? "is-ok" : "is-bad"}`);
    const dotClass = check.ok ? "dot-brass" : (check.skipped ? "dot-muted" : "dot-eclipse");
    row.appendChild(makeEl("span", `badge-dot ${dotClass}`));
    const body = makeEl("div", "simple-health-check-body");
    body.appendChild(makeEl("div", "simple-health-check-label mono", check.label || check.id || ""));
    body.appendChild(makeEl("div", "simple-health-check-detail mono", check.detail || ""));
    row.appendChild(body);
    checkGrid.appendChild(row);
  });
  return checkGrid;
}

function buildHealthIssueCard(issue) {
  const sev = String(issue.severity || "info");
  const card = makeEl("article", `simple-health-issue is-${sev}`);
  const body = makeEl("div", "simple-health-issue-body");
  body.appendChild(makeEl("div", "simple-health-issue-title", issue.title || "Issue found"));
  body.appendChild(makeEl("div", "simple-health-issue-detail mono", issue.detail || ""));
  card.appendChild(body);
  const action = issue.action && typeof issue.action === "object" ? issue.action : null;
  if (action && action.id) {
    const btn = makeEl("button", "btn btn-brass-sm ceremonial", action.label || "Fix now");
    btn.type = "button";
    btn.dataset.simpleRepair = action.id;
    if (action.server_id) btn.dataset.serverId = action.server_id;
    card.appendChild(btn);
  }
  return card;
}

export function renderSimpleHealth(data) {
  setState("simpleHealthData", data || null);
  const summary = $("simple-health-summary");
  const results = $("simple-health-results");
  if (!summary || !results) return;
  const d = data && typeof data === "object" ? data : {};
  const issues = Array.isArray(d.issues) ? d.issues : [];
  const checks = Array.isArray(d.checks) ? d.checks : [];
  const errorCount = issues.filter((i) => i && i.severity === "error").length;
  summary.textContent = d.ok
    ? "Health check passed · local services, OAuth, and MCP tools are healthy"
    : `Found ${errorCount || issues.length} issue(s) · use the repair buttons below`;
  clearNode(results);
  results.appendChild(buildHealthChecksGrid(checks));

  if (issues.length === 0) {
    results.appendChild(makeEl("div", "simple-health-ok mono", "All good. You can return to Gemini and continue connecting."));
    return;
  }
  const issueList = makeEl("div", "simple-health-issues");
  issues.forEach((issue) => issueList.appendChild(buildHealthIssueCard(issue)));
  results.appendChild(issueList);
}
