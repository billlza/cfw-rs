import { testInEnglish } from "./support/english-messages.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { createProviderUI } from "../src/providers.js";

function fixture() {
  const state = { engine: { active: false, providerManagementAvailable: true }, profiles: [{ id: "A", active: true }],
    providers: [], ruleProviders: [], providerActions: new Set(), providerBulkActions: new Set() };
  const calls = [];
  const logs = [];
  const snapshot = { proxy_providers: [{ name: "Japan <script>", kind: "Proxy", vehicle_type: "HTTP", proxies: ["Tokyo"], extra: { updatable: true } }], rule_providers: [] };
  const responses = { providers_snapshot: snapshot, update_all_providers: { action: "update", requested: 1, succeeded: ["Japan"], failed: [] }, health_check_all_proxy_providers: { requested: 1, succeeded: ["Japan"], failed: [] } };
  const ui = createProviderUI({ state, invoke: async (command, args) => { calls.push({ command, args }); return await responses[command]; },
    appendLog: (...args) => logs.push(args), renderPage() {}, refreshProfile: async () => { state.engine.generation = 99; },
  });
  return { state, calls, logs, responses, ui };
}

testInEnglish("Off profiles support health checks and one atomic bulk update", async () => {
  const { ui, calls, state } = fixture();
  await ui.loadProvidersSnapshot();
  const page = ui.renderProviders();
  assert.match(page, /Japan &lt;script&gt;/u);
  assert.doesNotMatch(page, /<script>/u);
  assert.match(page, /data-provider-update="Japan &lt;script&gt;" >Update/u);
  await ui.handleProviderAction("update-all-providers");
  await ui.handleProviderAction("health-check-all");
  assert.deepEqual(calls.filter(({ command }) => command !== "providers_snapshot"), [
    { command: "update_all_providers", args: { expectedProfileId: "A" } },
    { command: "health_check_all_proxy_providers", args: { expectedProfileId: "A" } },
  ]);
  assert.equal(state.providerBulkActions.size, 0);
  assert.equal(state.engine.active, false);
});

test("provider responses cannot cross profile selection, including A to B to A", async () => {
  const { ui, state, responses } = fixture();
  let finish;
  responses.providers_snapshot = new Promise((resolve) => { finish = resolve; });
  const pending = ui.loadProvidersSnapshot();
  state.profiles = [{ id: "B", active: true }]; ui.providerSelectionChanged();
  state.profiles = [{ id: "A", active: true }]; ui.providerSelectionChanged();
  finish({ proxy_providers: [{ name: "stale", proxies: [] }], rule_providers: [] });
  assert.equal(await pending, false);
  assert.deepEqual(state.providers, []);
});

test("provider failure is reported without inventing a controller outage", async () => {
  const { ui, state, responses, logs } = fixture();
  await ui.loadProvidersSnapshot();
  ui.renderProviders();
  state.controllerStatus = "ready";
  // A rejected operation is consumed immediately by the invoked request.
  Object.defineProperty(responses, "update_all_providers", { get() { throw new Error("resource validation failed; old profile retained"); } });
  await ui.handleProviderAction("update-all-providers");
  assert.equal(state.controllerStatus, "ready");
  assert.ok(logs.some(([level, , message]) => level === "error" && message.includes("old profile retained")));
  assert.equal(state.providerBulkActions.size, 0);
});

test("provider operations wait for the new catalog to be rendered and carry its profile", async () => {
  const { ui, state, calls } = fixture();
  await ui.loadProvidersSnapshot();
  assert.match(ui.renderProviders(), /data-action="update-all-providers" >/u);
  const finishChange = ui.beginProviderProfileChange();
  assert.match(ui.renderProviders(), /data-action="update-all-providers" disabled/u);
  await ui.handleProviderAction("update-all-providers");
  state.profiles = [{ id: "B", active: true }];
  ui.providerSelectionChanged();
  await ui.handleProviderAction("health-check-all");
  await ui.loadProvidersSnapshot();
  finishChange();
  await ui.handleProviderAction("update-all-providers");
  assert.deepEqual(calls, [
    { command: "providers_snapshot", args: { expectedProfileId: "A" } },
    { command: "providers_snapshot", args: { expectedProfileId: "B" } },
  ]);
  assert.match(ui.renderProviders(), /data-action="update-all-providers" >/u);
  await ui.handleProviderAction("update-all-providers");
  assert.deepEqual(calls.at(-1), { command: "update_all_providers", args: { expectedProfileId: "B" } });
});

test("a failed reload keeps the last provider catalog available for retry", async () => {
  const { ui, state, responses } = fixture();
  await ui.loadProvidersSnapshot();
  const saved = responses.providers_snapshot;
  responses.providers_snapshot = Promise.reject(new Error("read interrupted"));
  assert.equal(await ui.loadProvidersSnapshot(), false);
  const page = ui.renderProviders();
  assert.match(page, /Japan &lt;script&gt;/u);
  assert.match(page, /data-action="retry-providers"/u);
  assert.match(page, /read interrupted/u);
  responses.providers_snapshot = saved;
  await ui.handleProviderAction("retry-providers");
  assert.equal(state.providerCapabilityError, null);
  assert.doesNotMatch(ui.renderProviders(), /data-action="retry-providers"/u);
});

test("single and bulk operations share the same busy state for each provider operation", async () => {
  const { ui, state, calls } = fixture();
  await ui.loadProvidersSnapshot();
  state.providerActions.add("proxy-update:Japan <script>");
  assert.match(ui.renderProviders(), /data-action="update-all-providers" disabled/u);
  await ui.handleProviderAction("update-all-providers");
  assert.equal(calls.length, 1);
  state.providerActions.clear();
  state.providerBulkActions.add("health-check-all");
  assert.match(ui.renderProviders(), /data-provider-health="Japan &lt;script&gt;" disabled/u);
  assert.match(ui.renderProviders(), /data-provider-update="Japan &lt;script&gt;" >/u);
});
