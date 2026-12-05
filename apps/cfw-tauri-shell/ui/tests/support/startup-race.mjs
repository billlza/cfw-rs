// The order in which the host's native startup work meets the dashboard's
// first reads and subscriptions, for the case a renderer is started with in
// CFM_TEST_STARTUP_RACE ("running" when it names none). The harness executes
// the real bootstrap under this deterministic native/event timing, and the
// matrix test runs it in fresh Node processes for the other cases.
import assert from "node:assert/strict";

const STARTUP_RACE_CASES = ["running", "off", "failed", "listen-refused", "after-subscribe", "stale-read"];
const ENGINE_EVENT = "cfw://engine-event";

/// Answers `responses` in the order of `scenario`, and returns how the host
/// takes a listener of the dashboard (`listen`) and what it observed.
export function raceStartup({ responses, listeners, runningEngine, offEngine },
  scenario = process.env.CFM_TEST_STARTUP_RACE ?? "running") {
  assert.ok(STARTUP_RACE_CASES.includes(scenario));
  const initialProfilesSnapshot = responses.profiles_snapshot;
  const observed = { nativeCompletionBeforeListener: false };
  let initialCompletionDelivered = false;
  const pendingEngine = {
    ...offEngine,
    snapshot: { desired_mode: "off", generation: 1, config_digest: null,
      state: { state: "failed", generation: 1, target: "off",
        error: "native startup reconciliation is pending" } },
  };
  const failedReconciliation = {
    ...pendingEngine,
    startup_recovery_available: true,
    snapshot: { ...pendingEngine.snapshot,
      state: { ...pendingEngine.snapshot.state, error: "native service status unavailable" } },
  };
  responses.engine_snapshot = pendingEngine;
  async function completeInitialNativeReconciliation() {
    if (initialCompletionDelivered) return;
    initialCompletionDelivered = true;
    responses.profiles_snapshot = initialProfilesSnapshot;
    responses.engine_snapshot = scenario === "off" ? offEngine
      : scenario === "failed" ? failedReconciliation : runningEngine;
    const listener = listeners.get(ENGINE_EVENT);
    observed.nativeCompletionBeforeListener = !listener;
    if (scenario === "stale-read") {
      responses.engine_snapshot = () => {
        const delayed = Promise.withResolvers();
        responses.engine_snapshot = runningEngine;
        queueMicrotask(async () => {
          try {
            await listeners.get(ENGINE_EVENT)({ event: ENGINE_EVENT, payload: { type: "snapshot_changed" } });
            delayed.resolve(offEngine);
          } catch (error) { delayed.reject(error); }
        });
        return delayed.promise;
      };
    }
    if (listener) await listener({ event: ENGINE_EVENT, payload: { type: "snapshot_changed" } });
  }
  responses.profiles_snapshot = async () => {
    if (scenario !== "after-subscribe") await completeInitialNativeReconciliation();
    return initialProfilesSnapshot;
  };
  return {
    scenario,
    observed,
    /// Takes a listener of the dashboard, which `register` records, or
    /// refuses it.
    async listen(event, register) {
      if (event === ENGINE_EVENT && scenario === "listen-refused") {
        throw new Error("engine listener registration refused");
      }
      register();
      if (event === ENGINE_EVENT && scenario === "after-subscribe") await completeInitialNativeReconciliation();
    },
  };
}
