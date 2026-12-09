// The end of the startup. The automatic check for updates can wait on the
// network for up to a minute, and an engine that already runs when the
// dashboard loads, as after a reload of the dashboard, streams its connections
// and request logs, and the status bar counts its runtime, without waiting for
// it.
import assert from "node:assert/strict";
import test from "node:test";

process.env.CFM_TEST_STARTUP_CHECK = "held";
const { heldStartupCheck, intervalCallbacks, invoked, state } = await import("./support/render-harness.mjs");

test("an engine that runs at startup streams while the automatic check for updates waits", async () => {
  assert.equal(state.engine.active, true);
  assert.equal(invoked.filter((command) => command === "check_for_updates").length, 1, "the automatic check was asked for");
  assert.deepEqual(["start_connections_stream", "start_log_stream"].filter((command) => invoked.includes(command)),
    ["start_connections_stream", "start_log_stream"], "both streams started before the check answered");
  assert.equal(intervalCallbacks.filter(({ delay }) => delay === 1000).length, 1, "the status bar counts the runtime");

  heldStartupCheck.resolve({ available: false, current: "0.4.0" });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.deepEqual(state.logs.filter((entry) => entry.source === "updater" && entry.level === "error"), []);
  assert.equal(invoked.filter((command) => command === "start_connections_stream").length, 1, "the streams started once");
});
