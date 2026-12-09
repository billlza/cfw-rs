// Reads whose answers come in another order than they were asked. The page
// asks again because something may have changed since the last read, so it
// takes the answer to the read it asked last, and an earlier answer that
// comes after it, or an earlier failure, changes nothing.
import { host, settle, spy } from "./support/fake-host.mjs";
import { outcome } from "./support/outcome.mjs";
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { state } from "../src/state.js";
import { createRuntimeProjection } from "../src/runtime-projection.js";
import { createProfileData } from "../src/profile-data.js";
import { loadRetirementStatus } from "../src/migration-session.js";

/// Answers each call of `command` with a promise that the test settles, in
/// the order of the calls.
function answersInTurn(command) {
  const answers = [];
  host.respond(command, () => {
    const answer = Promise.withResolvers();
    answers.push(answer);
    return answer.promise;
  });
  return answers;
}

/// Starts a read, and a second one once the first has asked the host, and
/// answers the second with `last`. Answers what became of the first once it
/// is answered with `first`: a value, or an Error to refuse it with.
async function overtaken(command, read, last, first) {
  const answers = answersInTurn(command);
  const earlier = read();
  await settle();
  const later = read();
  await settle();
  assert.equal(answers.length, 2, `both reads asked for ${command}`);
  answers[1].resolve(last);
  assert.notEqual(await outcome(later), "still waiting", "the later read ends with its answer");
  if (first instanceof Error) answers[0].reject(first);
  else answers[0].resolve(first);
  return outcome(earlier);
}

beforeEach(() => {
  host.reset();
  state.logs = [];
  state.payload = { product: { name: "Clash for Mac", operating_system: "macos" }, native_ui: {} };
  state.profilesUnavailableReason = null;
  state.invalidProfiles = [];
});

test("the projection is that of the last read, whichever answer comes last", async () => {
  // Its port is the one General copies proxy commands for.
  state.profiles = [{ id: "home", name: "Home", active: true }];
  const { loadRuntimeProjection } = createRuntimeProjection({ runtimeSettingsUI: { load: async () => true } });
  const projection = (port) => JSON.stringify({ inbounds: [{ type: "mixed", tag: "cfw-system-proxy", listen: "127.0.0.1", listen_port: port }] });
  assert.equal(await overtaken("read_runtime_config_text", loadRuntimeProjection, projection(7891), projection(7890)), false);
  assert.deepEqual([state.projection.mixedPort, state.projection.error], [7891, null]);
  assert.equal(await overtaken("read_runtime_config_text", loadRuntimeProjection, projection(7892), new Error("unreadable")), false);
  assert.deepEqual([state.projection.mixedPort, state.projection.error], [7892, null]);
  assert.deepEqual(state.logs, [], "a failure of a read that is not taken is not reported");
  // A read that a later one overtakes while it reads the settings asks the host nothing.
  const answers = answersInTurn("read_runtime_config_text");
  const earlier = loadRuntimeProjection();
  const later = loadRuntimeProjection();
  await settle();
  assert.equal(answers.length, 1);
  answers[0].resolve(projection(7893));
  assert.deepEqual([await outcome(earlier), await outcome(later), state.projection.mixedPort], [false, true, 7893]);
});

test("the profile list is that of the last read, whichever answer comes last", async () => {
  state.profiles = [];
  const data = createProfileData({ cancelDelayTest: spy(), loadProvidersSnapshot: spy(async () => true),
    providerSelectionChanged: spy(), loadEngineStatus: spy(async () => true), loadRuntimeProjection: spy(async () => true) });
  const listing = (...ids) => ({ profiles: ids.map((id) => ({ id, name: id, source_kind: "local", active: false })), invalid_profiles: [] });
  const ids = () => state.profiles.map(({ id }) => id);
  assert.equal(await overtaken("profiles_snapshot", data.loadProfilesSnapshot, listing("work", "home"), listing("work")), false);
  assert.deepEqual(ids(), ["work", "home"]);
  assert.equal(await overtaken("profiles_snapshot", data.loadProfilesSnapshot, listing("home"), new Error("repository busy")), false);
  assert.deepEqual([ids(), state.profilesUnavailableReason], [["home"], null]);
  assert.deepEqual(state.logs, [], "a failure of a read that is not taken is not reported");
});

test("the legacy retirement status is that of the last read, whichever answer comes last", async () => {
  // A cleanup that has ended holds no network control.
  assert.equal(await overtaken("legacy_retirement_status", loadRetirementStatus, { state: "cleared" }, { state: "cleaning" }), undefined);
  assert.deepEqual(state.retirement, { state: "cleared" });
  assert.equal(await overtaken("legacy_retirement_status", loadRetirementStatus, { state: "cleared" }, new Error("unreadable")), undefined);
  assert.deepEqual(state.retirement, { state: "cleared" });
  assert.deepEqual(state.logs, [], "a failure of a read that is not taken is not reported");
});
