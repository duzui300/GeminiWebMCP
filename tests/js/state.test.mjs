import test from "node:test";
import assert from "node:assert/strict";

import {
  state,
  getState,
  setState,
  patchState,
  toggleStateFlag,
  incrementSessionGen,
  appendLogEntries,
  clearLogEntries,
  setPendingActionInFlight,
  deletePendingActionInFlight,
  clearPendingActionsInFlight,
  resetSessionState,
} from "../../src/admin_static/js/state.js";

test("state encapsulation: getState, setState, patchState, and unknown key guard", () => {
  resetSessionState();
  assert.equal(getState("activeTab"), "workers");
  assert.equal(setState("activeTab", "logs"), "logs");
  assert.equal(getState("activeTab"), "logs");
  assert.equal(state.activeTab, "logs");

  patchState({ selectedServerId: "alpha", logService: "bridge" });
  assert.equal(getState("selectedServerId"), "alpha");
  assert.equal(getState("logService"), "bridge");

  assert.throws(() => getState("doesNotExist"), /Unknown admin UI state key/);
  assert.throws(() => setState("doesNotExist", 123), /Unknown admin UI state key/);
  assert.throws(() => toggleStateFlag("doesNotExist"), /Unknown admin UI state key/);
});

test("state encapsulation: toggleStateFlag and incrementSessionGen", () => {
  resetSessionState();
  assert.equal(getState("widgetMode"), false);
  assert.equal(toggleStateFlag("widgetMode"), true);
  assert.equal(getState("widgetMode"), true);
  assert.equal(toggleStateFlag("widgetMode"), false);

  const before = getState("sessionGen");
  assert.equal(incrementSessionGen(), before + 1);
  assert.equal(getState("sessionGen"), before + 1);
});

test("state encapsulation: appendLogEntries cap and clearLogEntries", () => {
  resetSessionState();
  appendLogEntries([{ seq: 1 }, { seq: 2 }, { seq: 3 }], 4);
  assert.equal(getState("logEntries").length, 3);

  appendLogEntries([{ seq: 4 }, { seq: 5 }], 4);
  assert.deepEqual(
    getState("logEntries").map((e) => e.seq),
    [2, 3, 4, 5]
  );

  clearLogEntries();
  assert.deepEqual(getState("logEntries"), []);
});

test("state encapsulation: pendingActionsInFlight helpers and resetSessionState", () => {
  resetSessionState();
  setPendingActionInFlight("req-1", "approve");
  assert.equal(getState("pendingActionsInFlight").get("req-1"), "approve");
  assert.equal(deletePendingActionInFlight("req-1"), true);
  assert.equal(getState("pendingActionsInFlight").has("req-1"), false);

  setPendingActionInFlight("req-2", "deny");
  clearPendingActionsInFlight();
  assert.equal(getState("pendingActionsInFlight").size, 0);

  setState("authenticated", true);
  setState("csrfToken", "tok-123");
  const genBeforeReset = getState("sessionGen");
  resetSessionState();
  assert.equal(getState("authenticated"), false);
  assert.equal(getState("csrfToken"), "");
  assert.equal(getState("sessionGen"), genBeforeReset + 1);
});
