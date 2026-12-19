import { testInEnglish } from "./support/english-messages.mjs";
import assert from "node:assert/strict";
import test from "node:test";

import { engineStateLabel, normalizeEngineStatus, summarizeEngineEvent, systemProxyValueLabel, tunnelValueLabel } from "../src/engine-status-model.js";

function proxyEnvelope(overrides = {}) {
  return {
    snapshot: {
      desired_mode: "system_proxy",
      generation: 9,
      config_digest: "abc123",
      state: {
        state: "proxy_active",
        runtime: {
          owner: "proxy_agent",
          context: { installation_id: "installation", config_epoch: 4, generation: 9 },
          config_digest: "abc123",
          ready: true,
        },
      },
    },
    capabilities: { system_proxy: true, tunnel: false, provider_management: false },
    unavailable_reason: "Packet Tunnel is not linked",
    ...overrides,
  };
}

test("Windows runtime owners preserve mode and identity checks in the shared UI", () => {
  for (const [mode, state, owner, wrongOwner] of [
    ["local_proxy", "local_proxy_active", "windows_user_agent", "windows_tunnel_service"],
    ["system_proxy", "proxy_active", "windows_user_agent", "windows_tunnel_service"],
    ["tunnel", "tunnel_active", "windows_tunnel_service", "windows_user_agent"],
    ["tunnel_system_proxy", "tunnel_system_proxy_active", "windows_tunnel_service", "windows_user_agent"],
  ]) {
    const envelope = proxyEnvelope();
    envelope.snapshot.desired_mode = mode;
    envelope.snapshot.state.state = state;
    envelope.snapshot.state.runtime.owner = owner;
    const active = normalizeEngineStatus(envelope);
    assert.equal(active.active, true);
    assert.equal(active.runtimeIdentity.owner, owner);
    envelope.snapshot.state.runtime.owner = wrongOwner;
    assert.throws(() => normalizeEngineStatus(envelope), /identity/u);
    envelope.snapshot.state.runtime.owner = "unrecognized_windows_owner";
    assert.throws(() => normalizeEngineStatus(envelope), /identity/u);
    envelope.snapshot.state.runtime.owner = owner;
    envelope.snapshot.state.runtime.context.generation += 1;
    assert.throws(() => normalizeEngineStatus(envelope), /identity/u);
  }
});

test("startup recovery requires the typed capability and a failed Off snapshot", () => {
  const failed = {
    snapshot: { desired_mode: "off", generation: 0, config_digest: null,
      state: { state: "failed", target: "off", generation: 0, error: "Service update failed" } },
    startup_recovery_available: true,
  };
  assert.equal(normalizeEngineStatus(failed).startupRecoveryAvailable, true);
  for (const flag of [undefined, false, "true", 1, null]) {
    assert.equal(normalizeEngineStatus({ ...failed, startup_recovery_available: flag }).startupRecoveryAvailable, false);
  }
  for (const snapshot of [
    { ...failed.snapshot, desired_mode: "system_proxy" },
    { ...failed.snapshot, state: { ...failed.snapshot.state, target: "tunnel" } },
    { ...failed.snapshot, state: { state: "off" } },
  ]) {
    assert.equal(normalizeEngineStatus({ ...failed, snapshot }).startupRecoveryAvailable, false);
  }
  assert.equal(normalizeEngineStatus({ ...proxyEnvelope(), startup_recovery_available: true }).startupRecoveryAvailable, false);
});

testInEnglish("combined readiness checks both switches only after one ready tunnel attestation", () => {
  const envelope = proxyEnvelope();
  envelope.snapshot.desired_mode = "tunnel_system_proxy";
  envelope.snapshot.state.state = "tunnel_system_proxy_active";
  envelope.snapshot.state.runtime.owner = "packet_tunnel_system_extension";
  envelope.capabilities.tunnel = true;
  const active = normalizeEngineStatus(envelope);
  assert.equal(active.mode, "tunnel-system-proxy");
  assert.equal(active.systemProxyActive, true);
  assert.equal(active.tunnelActive, true);
  assert.equal(systemProxyValueLabel(active), "On");
  assert.equal(tunnelValueLabel(active), "On");
  envelope.snapshot.state = { state: "failed", target: "tunnel_system_proxy", error: "startup failed", generation: 9 };
  const failed = normalizeEngineStatus(envelope);
  assert.equal(failed.systemProxyActive, false);
  assert.equal(failed.tunnelActive, false);
  assert.equal(systemProxyValueLabel(failed), "Failed");
  assert.equal(tunnelValueLabel(failed), "Failed");
});

test("the combined mode's capability is read on its own and only as an explicit true", () => {
  for (const [value, expected] of [[true, true], [false, false], [undefined, false], ["true", false], [1, false], [null, false]]) {
    const envelope = proxyEnvelope();
    envelope.capabilities = { system_proxy: true, tunnel: true, tunnel_system_proxy: value };
    const engine = normalizeEngineStatus(envelope);
    assert.equal(engine.systemProxyAvailable, true);
    assert.equal(engine.tunnelAvailable, true);
    assert.equal(engine.tunnelSystemProxyAvailable, expected, String(value));
  }
});

testInEnglish("accepts an identity-bound active proxy snapshot", () => {
  const engine = normalizeEngineStatus(proxyEnvelope());
  assert.equal(engine.mode, "system-proxy");
  assert.equal(engine.state, "ProxyActive");
  assert.equal(engine.active, true);
  assert.equal(engine.systemProxyActive, true);
  assert.equal(engine.tunnelAvailable, false);
  assert.equal(engine.providerManagementAvailable, false);
  assert.deepEqual(engine.runtimeIdentity, {
    owner: "proxy_agent",
    context: { installation_id: "installation", config_epoch: 4, generation: 9 },
    config_digest: "abc123",
    ready: true,
  });
  assert.equal(engineStateLabel(engine), "On");
  assert.equal(systemProxyValueLabel(engine), "On");
  assert.equal(tunnelValueLabel(engine), "Off");
});

testInEnglish("a local proxy core never lights either OS integration switch", () => {
  const envelope = proxyEnvelope();
  envelope.snapshot.desired_mode = "local_proxy";
  envelope.snapshot.state.state = "local_proxy_active";
  envelope.capabilities.local_proxy = true;
  const local = normalizeEngineStatus(envelope);
  assert.equal(local.mode, "local-proxy");
  assert.equal(local.active, true);
  assert.equal(local.localProxyAvailable, true);
  assert.equal(local.systemProxyActive, false);
  assert.equal(local.tunnelActive, false);
  assert.equal(systemProxyValueLabel(local), "Off");
  assert.equal(tunnelValueLabel(local), "Off");
  assert.equal(engineStateLabel(local), "Local proxy");
  for (const state of ["local_proxy_starting", "local_proxy_stopping"]) {
    envelope.snapshot.state = { state, generation: 9 };
    const pending = normalizeEngineStatus(envelope);
    assert.equal(pending.active, false);
    assert.equal(systemProxyValueLabel(pending), "Off");
    assert.equal(tunnelValueLabel(pending), "Off");
  }
  envelope.snapshot.state = { state: "local_proxy_active", runtime: { ...local.runtimeIdentity, owner: "packet_tunnel_system_extension" } };
  assert.throws(() => normalizeEngineStatus(envelope), /identity/u);
});

testInEnglish("mode labels retain stopping state while another mode is requested", () => {
  assert.equal(systemProxyValueLabel({ state: "ProxyStopping", desiredMode: "tunnel" }), "Stopping…");
  assert.equal(tunnelValueLabel({ state: "TunnelStopping", desiredMode: "system-proxy" }), "Stopping…");
  assert.equal(systemProxyValueLabel({ state: "ProxyStarting", desiredMode: "system-proxy" }), "Starting…");
  assert.equal(systemProxyValueLabel({ state: "Failed", desiredMode: "system-proxy" }), "Failed");
  assert.equal(systemProxyValueLabel({ state: "Failed", desiredMode: "tunnel" }), "Off");
});

test("rejects active state with a mismatched generation, owner, digest or readiness", () => {
  const wrongGeneration = proxyEnvelope();
  wrongGeneration.snapshot.state.runtime.context.generation = 8;
  assert.throws(() => normalizeEngineStatus(wrongGeneration), /identity/u);

  const wrongOwner = proxyEnvelope();
  wrongOwner.snapshot.state.runtime.owner = "packet_tunnel_system_extension";
  assert.throws(() => normalizeEngineStatus(wrongOwner), /identity/u);

  const wrongDigest = proxyEnvelope();
  wrongDigest.snapshot.state.runtime.config_digest = "other";
  assert.throws(() => normalizeEngineStatus(wrongDigest), /identity/u);

  const notReady = proxyEnvelope();
  notReady.snapshot.state.runtime.ready = false;
  assert.throws(() => normalizeEngineStatus(notReady), /identity/u);

  const missingInstallation = proxyEnvelope();
  missingInstallation.snapshot.state.runtime.context.installation_id = "";
  assert.throws(() => normalizeEngineStatus(missingInstallation), /identity/u);

  const unsafeEpoch = proxyEnvelope();
  unsafeEpoch.snapshot.state.runtime.context.config_epoch = Number.MAX_SAFE_INTEGER + 1;
  assert.throws(() => normalizeEngineStatus(unsafeEpoch), /identity/u);
});

test("rejects a malformed envelope instead of assuming Off", () => {
  assert.throws(() => normalizeEngineStatus(null), /envelope/u);
  assert.throws(() => normalizeEngineStatus({}), /envelope/u);
  assert.throws(
    () => normalizeEngineStatus({ snapshot: { desired_mode: "off", generation: 0, state: { state: "nope" } } }),
    /state is invalid/u,
  );
  assert.throws(
    () => normalizeEngineStatus({ snapshot: { desired_mode: "off", generation: -1, state: { state: "off" } } }),
    /generation is invalid/u,
  );
  assert.throws(
    () => normalizeEngineStatus({ snapshot: { desired_mode: "script", generation: 0, state: { state: "off" } } }),
    /mode is invalid/u,
  );
});

testInEnglish("keeps the fail-closed capability reason and the tunnel lifecycle labels", () => {
  const failed = normalizeEngineStatus({
    snapshot: {
      desired_mode: "tunnel",
      generation: 4,
      config_digest: null,
      state: { state: "failed", generation: 4, target: "tunnel", error: "signed Host Bridge is unavailable" },
    },
    capabilities: { system_proxy: false, tunnel: false },
    unavailable_reason: "native runtime unavailable",
  });
  assert.equal(failed.state, "Failed");
  assert.equal(failed.active, false);
  assert.equal(failed.tunnelAvailable, false);
  assert.equal(failed.availabilityReason, "signed Host Bridge is unavailable");
  assert.equal(tunnelValueLabel(failed), "Failed");

  const awaiting = normalizeEngineStatus({
    snapshot: {
      desired_mode: "tunnel",
      generation: 2,
      config_digest: null,
      state: { state: "awaiting_approval", generation: 2 },
    },
    capabilities: { system_proxy: true, tunnel: true, tunnel_system_proxy: true },
  });
  assert.equal(awaiting.state, "AwaitingApproval");
  assert.equal(tunnelValueLabel(awaiting), "Needs approval");
  assert.equal(awaiting.availabilityReason, null);
});

test("redacts and bounds engine boundary failures before they reach the log pane", () => {
  const summary = summarizeEngineEvent({
    type: "boundary_failure",
    message: "https://example.test/path?token=query-secret Authorization: Bearer bearer-secret password=plain-secret",
  });
  assert.equal(summary.includes("query-secret"), false);
  assert.equal(summary.includes("bearer-secret"), false);
  assert.equal(summary.includes("plain-secret"), false);
  assert.match(summary, /\[redacted\]/u);
  assert.equal(summarizeEngineEvent({ type: "state", message: "x".repeat(4096) }).length, 2048);
  assert.equal(summarizeEngineEvent(null), "invalid engine event payload");
});

test("a reason or an event of the engine is bounded between characters", () => {
  // U+1F600 takes two code units, and the bound of a reason, 512 of them,
  // ends between the two.
  const reason = `${"r".repeat(511)}\u{1F600} and more`;
  const bounded = (text) => [text.length, text.isWellFormed()];
  assert.deepEqual(bounded(normalizeEngineStatus(proxyEnvelope({ unavailable_reason: reason })).availabilityReason), [511, true]);
  assert.deepEqual(bounded(normalizeEngineStatus(proxyEnvelope({ cutover_unavailable_reason: reason })).cutoverReason), [511, true]);
  const failed = proxyEnvelope({ unavailable_reason: null });
  failed.snapshot = { desired_mode: "tunnel", generation: 4, config_digest: null,
    state: { state: "failed", generation: 4, target: "tunnel", error: reason } };
  assert.deepEqual(bounded(normalizeEngineStatus(failed).availabilityReason), [511, true]);
  // "state: " and 2,040 more fill 2,047 of the 2,048 an event keeps.
  assert.deepEqual(bounded(summarizeEngineEvent({ type: "state", message: `${"x".repeat(2040)}\u{1F600}` })), [2047, true]);
});

testInEnglish("a failed snapshot pending its recheck is flagged and labelled as a wait, not a verdict", () => {
  const failed = (state) => proxyEnvelope({
    snapshot: { desired_mode: "system_proxy", generation: 3, config_digest: null, state },
  });
  const pending = normalizeEngineStatus(failed({
    state: "failed", target: "system_proxy", generation: 3, recheck_pending: true,
    error: "native operation query_status failed: Busy: Global Authority mutation is busy.",
  }));
  assert.equal(pending.observationRecheckPending, true);
  assert.equal(pending.state, "Failed");
  assert.equal(pending.active, false, "a pending recheck never lights the network up");
  assert.equal(engineStateLabel(pending), "Reconfirming…");
  assert.equal(systemProxyValueLabel(pending), "Reconfirming…");
  assert.equal(tunnelValueLabel(pending), "Off");

  const definitive = normalizeEngineStatus(failed({
    state: "failed", target: "system_proxy", generation: 3, recheck_pending: false, error: "denied",
  }));
  assert.equal(definitive.observationRecheckPending, false);
  assert.equal(engineStateLabel(definitive), "Failed");
  assert.equal(systemProxyValueLabel(definitive), "Failed");
  for (const value of ["yes", 1, undefined]) {
    const loose = normalizeEngineStatus(failed({ state: "failed", target: "system_proxy", generation: 3, recheck_pending: value, error: "x" }));
    assert.equal(loose.observationRecheckPending, false, `recheck_pending=${String(value)} is not a pending recheck`);
  }
  assert.equal(normalizeEngineStatus(failed({ state: "off" })).observationRecheckPending, false);
});

test("service approval is bound to a recoverable failed Off observation", () => {
  const failed = {
    snapshot: { desired_mode: "off", generation: 0, config_digest: null,
      state: { state: "failed", target: "off", generation: 0, error: "ProxyAgentApprovalRequired" } },
    startup_recovery_available: true,
  };
  assert.equal(normalizeEngineStatus(failed).serviceApproval, null);
  for (const service of ["global_authority", "proxy_agent"]) {
    const envelope = { ...failed, service_approval: service };
    assert.equal(normalizeEngineStatus(envelope).serviceApproval, service);
    assert.throws(() => normalizeEngineStatus({ ...envelope, startup_recovery_available: false }), /service approval/u);
    assert.throws(() => normalizeEngineStatus({ ...envelope, snapshot: proxyEnvelope().snapshot }), /service approval/u);
    assert.throws(() => normalizeEngineStatus({ ...envelope, snapshot: {
      ...failed.snapshot, state: { ...failed.snapshot.state, recheck_pending: true },
    } }), /service approval/u);
  }
  assert.throws(() => normalizeEngineStatus({ ...failed, service_approval: "unknown_service" }), /service approval/u);
});
