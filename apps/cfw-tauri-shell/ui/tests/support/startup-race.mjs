// The order in which the host's native startup work meets the dashboard's
// first reads and subscriptions, for the case a renderer is started with in
// CFM_TEST_STARTUP_RACE ("running" when it names none). The harness executes
// the real bootstrap under this deterministic native/event timing, and the
// matrix test runs it in fresh Node processes for the other cases.
//
// In "profile-saved", the host's profiles also hold Office, a subscription
// that is not running. The native work ends as in "running", and a background
// update saves Office again just before the host takes the dashboard's
// listener for such updates, the last moment at which the dashboard cannot
// hear of it. startup-profiles.test.mjs starts a renderer so.
import assert from "node:assert/strict";

const STARTUP_RACE_CASES = ["running", "off", "failed", "listen-refused", "after-subscribe", "stale-read", "profile-saved"];
const ENGINE_EVENT = "cfw://engine-event";
const UPDATES_EVENT = "cfw://subscription-updates";
const NOW = Math.floor(Date.now() / 1000);
/// When Office was saved before the dashboard started, and when the
/// background update saves it again.
export const OFFICE_SAVED = Object.freeze({ before: NOW - 2 * 3600, again: NOW });

/// The profiles of `snapshot`, and Office as it was saved at `savedAt`.
function withOffice(snapshot, savedAt) {
  const office = { id: "office", name: "Office", active: false, bytes: 1024, updated_epoch_secs: savedAt, source_kind: "subscription" };
  return { ...snapshot, profiles: [...snapshot.profiles, office] };
}

/// Answers `responses` in the order of `scenario`, and returns how the host
/// takes a listener of the dashboard (`listen`) and what it observed.
export function raceStartup({ responses, listeners, runningEngine, offEngine },
  scenario = process.env.CFM_TEST_STARTUP_RACE ?? "running") {
  assert.ok(STARTUP_RACE_CASES.includes(scenario));
  const hostProfiles = responses.profiles_snapshot;
  // The profiles the host holds.
  let hostProfilesNow = scenario === "profile-saved" ? withOffice(hostProfiles, OFFICE_SAVED.before) : hostProfiles;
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
    responses.profiles_snapshot = hostProfilesNow;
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
  /// A background update saves Office again, and the host tells the dashboard
  /// if it listens: an event that no one listens for is lost. A first read
  /// still to come ends the native work and answers with what the host holds.
  async function saveOfficeAgain() {
    hostProfilesNow = withOffice(hostProfiles, OFFICE_SAVED.again);
    if (responses.profiles_snapshot !== firstRead) responses.profiles_snapshot = hostProfilesNow;
    await listeners.get(UPDATES_EVENT)?.({ event: UPDATES_EVENT, payload: {
      interval: "daily", profiles: [], updated: [{ id: "office", name: "Office", reset_proxy_groups: [] }],
    } });
  }
  const firstRead = async () => {
    if (scenario !== "after-subscribe") await completeInitialNativeReconciliation();
    return hostProfilesNow;
  };
  responses.profiles_snapshot = firstRead;
  return {
    scenario,
    observed,
    /// Takes a listener of the dashboard, which `register` records, or
    /// refuses it.
    async listen(event, register) {
      if (event === ENGINE_EVENT && scenario === "listen-refused") {
        throw new Error("engine listener registration refused");
      }
      if (event === UPDATES_EVENT && scenario === "profile-saved") await saveOfficeAgain();
      register();
      if (event === ENGINE_EVENT && scenario === "after-subscribe") await completeInitialNativeReconciliation();
    },
  };
}
