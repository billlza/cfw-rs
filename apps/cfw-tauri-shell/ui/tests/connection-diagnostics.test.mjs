import { testInEnglish } from "./support/english-messages.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { createConnectionDiagnostics } from "../src/connection-diagnostics.js";
import { expectsStunRefusal, httpVerdict, normalizedIp, udpComparison } from "../src/connection-diagnostics-model.js";
import { probeWebRtc } from "../src/connection-webrtc.js";

const report = () => ({ observed_at_ms: 1793836800000, route: { kind: "engine_proxy", port: 7890 },
  system_egress: { status: "observed", value: { ip: "192.0.2.1", country: "GB" } },
  routed_egress: { status: "observed", value: { ip: "198.51.100.1", country: "JP" } },
  ipv4: { status: "observed", value: "198.51.100.1" }, ipv6: { status: "failed", reason: "connection_failed" },
  services: [{ name: "Claude", host: "claude.ai", response: { status: "observed", value: { http_status: 403, elapsed_ms: 128 } }, egress: { status: "failed", reason: "http_refused" } }],
});
const setup = (invoke, webRtc, readRevision = () => 1) => {
  const state = { engine: { active: true, generation: 1 }, mode: "Rule", proxyGroups: [{ name: "default", now: "one" }] };
  const runtime = { engineIdentityEpoch: 1 };
  const view = createConnectionDiagnostics({ state, runtime, webRtc, renderPage() {}, requestId: () => "test-request",
    invoke: (command, args) => command === "connection_network_revision" ? readRevision() : invoke(command, args),
  });
  return { state, runtime, view };
};

testInEnglish("opening diagnostics is passive; IPs are absent from markup until explicitly revealed", async () => {
  const calls = [];
  const { view } = setup(async (command) => { calls.push(command); return report(); });
  view.render();
  assert.deepEqual(calls, []);
  await view.actions["diagnostic-run"]();
  assert.deepEqual(calls, ["connection_diagnostics"]);
  const hidden = view.render();
  assert.ok(!hidden.includes("192.0.2.1") && !hidden.includes("198.51.100.1"));
  assert.match(hidden, /Access refused or challenged/u);
  assert.doesNotMatch(hidden, /Trust score|No leaks|73/u);
  view.actions["diagnostic-hide"]();
  assert.match(view.render(), /198\.51\.100\.1/u);
});

testInEnglish("pending requests are deduplicated and engine or selection changes reject their results", async () => {
  let finish;
  let calls = 0;
  const started = Promise.withResolvers();
  const { state, view } = setup(() => { calls++; started.resolve(); return new Promise((resolve) => { finish = resolve; }); });
  const running = view.actions["diagnostic-run"]();
  await view.actions["diagnostic-run"]();
  await started.promise;
  assert.equal(calls, 1);
  state.proxyGroups[0].now = "two";
  finish(report());
  await running;
  assert.match(view.render(), /network configuration changed/u);
  view.actions["diagnostic-hide"]();
  assert.doesNotMatch(view.render(), /198\.51\.100\.1/u);
});

testInEnglish("switching routing mode makes the old HTTPS result ineligible for UDP comparison", async () => {
  const { state, view } = setup(
    async () => report(),
    async () => ({ status: "observed", addresses: ["192.0.2.1"] }),
  );
  await view.actions["diagnostic-run"]();
  state.mode = "Direct";
  assert.match(view.render(), /These results predate a network change/u);

  await view.actions["diagnostic-udp"]();
  assert.match(view.render(), /No comparable HTTPS result/u);
  assert.doesNotMatch(view.render(), /Different UDP and HTTPS exits observed/u);
});

testInEnglish("a host routing change invalidates results without waiting for the dashboard snapshot", async () => {
  let finish;
  const started = Promise.withResolvers();
  const { view } = setup(
    async () => report(),
    () => new Promise((resolve) => { finish = resolve; started.resolve(); }),
  );
  await view.actions["diagnostic-run"]();
  const pending = view.actions["diagnostic-udp"]();
  await started.promise;
  view.onRoutingModeChanged();
  finish({ status: "observed", addresses: ["198.51.100.1"] });
  await pending;
  assert.match(view.render(), /These results predate a network change/u);
  assert.match(view.render(), /network configuration changed/u);
  assert.doesNotMatch(view.render(), /Observed UDP and HTTPS exits match/u);
});

testInEnglish("a route change during ICE retains partial addresses and the timeout without attributing the exit", async () => {
  let finish;
  const started = Promise.withResolvers();
  const { state, view } = protectedSetup(() => new Promise((resolve) => { finish = resolve; started.resolve(); }));
  const pending = view.actions["diagnostic-udp"]();
  await started.promise;
  state.engine.tunnelActive = false;
  finish({ status: "failed", reason: "timeout", addresses: ["198.51.100.1", "2001:db8::1"] });
  await pending;

  const hidden = view.render();
  assert.match(hidden, /network configuration changed/u);
  assert.match(hidden, /UDP check timed out/u);
  assert.doesNotMatch(hidden, /198\.51\.100\.1|2001:db8::1|still observed a UDP exit|UDP and HTTPS exits/u);
  view.actions["diagnostic-hide"]();
  const revealed = view.render();
  assert.ok(revealed.includes("198.51.100.1") && revealed.includes("2001:db8::1"));
});

testInEnglish("refreshing HTTPS retains the earlier UDP observations and their timeout", async () => {
  const { view } = protectedSetup(async () => ({
    status: "failed", reason: "timeout", addresses: ["203.0.113.77"],
  }));
  await view.actions["diagnostic-udp"]();
  await view.actions["diagnostic-run"]();
  assert.doesNotMatch(view.render(), /203\.0\.113\.77/u);
  view.actions["diagnostic-hide"]();
  const text = view.render();
  assert.match(text, /203\.0\.113\.77/u);
  assert.match(text, /UDP check timed out/u);
  assert.match(text, /Different UDP and HTTPS exits observed/u);
});

testInEnglish("matching addresses from incomplete ICE gathering are reported as a partial match", async () => {
  for (const reason of ["timeout", "response_too_large"]) {
    const { view } = protectedSetup(async () => ({
      status: "failed", reason, addresses: ["198.51.100.1"],
    }));
    await view.actions["diagnostic-udp"]();
    await view.actions["diagnostic-run"]();
    const text = view.render();
    assert.match(text, /UDP addresses gathered so far match/u);
    assert.doesNotMatch(text, /Observed UDP and HTTPS exits match\./u);
    assert.match(text, /still observed a UDP exit/u);
    assert.match(text, reason === "timeout" ? /Verification is incomplete/u : /Response exceeded the limit/u);
  }
});

testInEnglish("a new HTTPS report cannot attribute UDP addresses collected on a previous route", async () => {
  const { view } = protectedSetup(async () => ({
    status: "failed", reason: "timeout", addresses: ["203.0.113.77"],
  }));
  await view.actions["diagnostic-udp"]();
  view.onRoutingModeChanged();
  await view.actions["diagnostic-run"]();
  view.actions["diagnostic-hide"]();
  const text = view.render();
  assert.match(text, /203\.0\.113\.77/u);
  assert.match(text, /UDP check timed out/u);
  assert.match(text, /network configuration changed/u);
  assert.doesNotMatch(text, /still observed a UDP exit|UDP and HTTPS exits/u);
});

testInEnglish("macOS network changes during or between checks invalidate attribution even with the same engine", async () => {
  for (const changeDuringIce of [true, false]) {
    let revision = 1;
    const { state, view } = setup(
      async () => report(),
      async () => {
        if (changeDuringIce) revision++;
        return { status: "failed", reason: "timeout", addresses: ["203.0.113.77"] };
      },
      () => revision,
    );
    state.payload = { product: { operating_system: "macos" } };
    await view.actions["diagnostic-udp"]();
    if (!changeDuringIce) revision++;
    await view.actions["diagnostic-run"]();
    view.actions["diagnostic-hide"]();
    const text = view.render();
    assert.match(text, /203\.0\.113\.77/u);
    assert.match(text, /network configuration changed/u);
    assert.match(text, /UDP check timed out/u);
    assert.doesNotMatch(text, /UDP and HTTPS exits/u);
  }
});

testInEnglish("a failed Mac route observation keeps ICE addresses but cannot establish an exit comparison", async () => {
  let reads = 0;
  const { state, view } = setup(
    async () => report(),
    async () => ({ status: "observed", addresses: ["203.0.113.77"] }),
    () => {
      if (++reads === 4) throw new Error("private native error");
      return 1;
    },
  );
  state.payload = { product: { operating_system: "macos" } };
  await view.actions["diagnostic-run"]();
  await view.actions["diagnostic-udp"]();
  view.actions["diagnostic-hide"]();
  assert.match(view.render(), /203\.0\.113\.77/u);
  assert.match(view.render(), /network path could not be verified/u);
  assert.doesNotMatch(view.render(), /private native error|UDP and HTTPS exits/u);
});

testInEnglish("cancellation reaches the owned request and a late result never appears", async () => {
  let finish;
  const calls = [];
  const started = Promise.withResolvers();
  const { view } = setup((command, args) => {
    calls.push([command, args]);
    return command === "connection_diagnostics" ? new Promise((resolve) => { finish = resolve; started.resolve(); }) : Promise.resolve();
  });
  const running = view.actions["diagnostic-run"]();
  await started.promise;
  await view.actions["diagnostic-cancel"]();
  assert.deepEqual(calls[1], ["cancel_connection_diagnostics", { requestId: "test-request" }]);
  finish(report()); await running;
  assert.match(view.render(), /Cancelled/u);
  assert.doesNotMatch(view.render(), /Service connectivity/u);
});

testInEnglish("endpoint text is escaped and errors never echo untrusted content", async () => {
  const hostile = report(); hostile.services[0].name = '<img src=x onerror="attack">';
  const { view } = setup(async () => hostile);
  await view.actions["diagnostic-run"]();
  assert.doesNotMatch(view.render(), /<img/u);
  assert.match(view.render(), /&lt;img/u);
  const failed = setup(async () => { throw new Error("token=private <img>"); }).view;
  await failed.actions["diagnostic-run"]();
  assert.doesNotMatch(failed.render(), /token=private|<img/u);
  assert.match(failed.render(), /could not be completed/u);
});

test("HTTP challenges, authentication and throttling do not become availability success", () => {
  assert.equal(httpVerdict(200).tone, "ok");
  for (const code of [302, 401, 403, 429, 503]) assert.notEqual(httpVerdict(code).tone, "ok");
});

testInEnglish("IP classifications stay attributed, preserve zero and clear the previous result on failure", async () => {
  let click;
  let fail = false;
  const originalDocument = globalThis.document;
  globalThis.document = { querySelectorAll: () => [{ dataset: { diagnosticIp: "0" }, addEventListener: (_event, listener) => { click = listener; } }] };
  const calls = [];
  try {
    const { view } = setup(async (command, args) => {
      calls.push([command, args]);
      if (command === "connection_diagnostics") return report();
      assert.equal(command, "connection_ip_information");
      assert.equal(args.ip, "198.51.100.1");
      if (fail) throw new Error("provider_rate_limited");
      return { ip: args.ip, company: "<img src=x>", isp: "Example", asn: "AS64496", city: null, region: null, country: "Japan", timezone: "Asia/Tokyo",
        risk: { is_mobile: false, is_vpn: false, is_tor: false, is_proxy: false, is_datacenter: false, risk_score: 0 } };
    });
    await view.actions["diagnostic-run"]();
    assert.equal(calls.length, 1);
    view.bindPage(); await click();
    const result = view.render();
    assert.match(result, /IPQuery risk score<\/dt><dd>0<\/dd>/u);
    assert.match(result, /Not marked by source/u);
    assert.match(result, /not a risk probability or an official Claude score/u);
    assert.match(result, /ipquery\.io\/sources/u);
    assert.doesNotMatch(result, /198\.51\.100\.1|<img/u);
    fail = true;
    await click();
    assert.match(view.render(), /refused further lookups/u);
    assert.doesNotMatch(view.render(), /IPQuery risk score<\/dt>|Not marked by source/u);
  } finally {
    if (originalDocument === undefined) delete globalThis.document;
    else globalThis.document = originalDocument;
  }
});

test("UDP comparisons normalize IPv6 and do not compare different address families", () => {
  assert.equal(normalizedIp("2001:db8::1"), normalizedIp("2001:0DB8:0:0:0:0:0:1"));
  assert.equal(normalizedIp("2001:::1"), null);
  assert.equal(normalizedIp("999.1.2.3"), null);
  assert.equal(udpComparison(["2001:db8::1"], report()), "unconfirmed");
  assert.equal(udpComparison(["198.51.100.1"], report()), "matched");
  assert.equal(udpComparison(["198.51.100.1", "2001:db8::1"], report()), "unconfirmed");
  assert.equal(udpComparison(["192.0.2.1"], report()), "different");
});

test("IPv6 UDP exits with a dotted tail compare by address and keep the gathering result", () => {
  const reference = { ipv6: { status: "observed", value: "2001:db8::c000:201" } };
  const same = "2001:db8::192.0.2.1";
  const different = "2001:db8::192.0.2.2";
  assert.equal(udpComparison([same], reference), "matched");
  assert.equal(udpComparison([same], reference, false), "partial");
  assert.equal(udpComparison([same, different], reference, false), "different");
  assert.equal(udpComparison(["::ffff:c633:6401"], { ipv6: { status: "observed", value: "::ffff:198.51.100.1" } }), "matched");
  assert.equal(udpComparison(["::ffff:198.51.100.1"], report()), "unconfirmed");
  for (const invalid of ["2001:db8::192.00.2.1", "::ffff:192.0.2.256", "::ffff:192.0.2.1:1", "2001:db8::1]/"]) {
    assert.equal(normalizedIp(invalid), null);
  }
});

test("WebRTC is bounded, closes resources, and never treats missing candidates as protection", async () => {
  let peer;
  class Peer {
    closed = false; channelClosed = false;
    constructor() { peer = this; }
    createDataChannel() { return { close: () => { this.channelClosed = true; } }; }
    async createOffer() { return {}; }
    async setLocalDescription() {}
    close() { this.closed = true; }
  }
  const complete = probeWebRtc({ PeerConnection: Peer, timeoutMs: 100 });
  peer.onicecandidate({ candidate: { type: "host", protocol: "udp", address: "192.168.1.2" } });
  peer.onicecandidate({ candidate: null });
  assert.equal((await complete).reason, "no_udp_candidate");
  assert.ok(peer.closed && peer.channelClosed);
  const timed = await probeWebRtc({ PeerConnection: Peer, timeoutMs: 5 });
  assert.equal(timed.status, "failed"); assert.equal(timed.reason, "timeout");
  assert.ok(peer.closed && peer.channelClosed);
  const abort = new AbortController();
  const cancelled = probeWebRtc({ PeerConnection: Peer, signal: abort.signal });
  abort.abort(); assert.equal((await cancelled).reason, "cancelled");
  assert.ok(peer.closed && peer.channelClosed);
  assert.equal((await probeWebRtc({ PeerConnection: null })).status, "unsupported");
});

test("successful WebRTC reports only server-reflexive UDP candidates and closes the peer", async () => {
  let peer;
  class Peer {
    constructor() { peer = this; }
    createDataChannel() { return { close() {} }; }
    async createOffer() { return {}; }
    async setLocalDescription() {}
    close() { this.closed = true; }
  }
  const running = probeWebRtc({ PeerConnection: Peer });
  for (const type of ["host", "srflx", "srflx"]) peer.onicecandidate({ candidate: { type, protocol: "udp", address: "198.51.100.1" } });
  peer.onicecandidate({ candidate: null });
  assert.deepEqual(await running, { status: "observed", addresses: ["198.51.100.1"] });
  assert.equal(peer.closed, true);
});

test("STUN refusal is expected only with the switch on, an active tunnel and a covered routing mode", () => {
  const on = { protection: true, tunnelActive: true, mode: "Rule" };
  assert.equal(expectsStunRefusal(on), true);
  assert.equal(expectsStunRefusal({ ...on, mode: "Global" }), true);
  for (const change of [{ protection: false }, { protection: undefined }, { protection: "true" }, { tunnelActive: false },
    { tunnelActive: undefined }, { mode: "Direct" }, { mode: null }, { mode: "rule" }]) {
    assert.equal(expectsStunRefusal({ ...on, ...change }), false, JSON.stringify(change));
  }
});

const protectedSetup = (webRtc) => {
  const made = setup(async () => report(), webRtc);
  made.state.engine = { ...made.state.engine, tunnelActive: true };
  made.state.toggles = { webrtcLeakProtection: true };
  return made;
};

testInEnglish("an incomplete UDP check reports what failed with and without STUN protection", async () => {
  for (const [reason, message] of [
    ["timeout", /UDP check timed out\. Verification is incomplete\./u],
    ["no_udp_candidate", /No public UDP candidate was observed/u],
    ["webrtc_failed", /WebRTC could not complete the probe/u],
  ]) {
    for (const protection of [true, false]) {
      const { state, view } = protectedSetup(async () => ({ status: "failed", reason, addresses: [] }));
      state.toggles.webrtcLeakProtection = protection;
      await view.actions["diagnostic-udp"]();
      assert.match(view.render(), message);
      assert.doesNotMatch(view.render(), /as expected|still observed a UDP exit/u);
    }
  }
});

testInEnglish("a browser that reports addresses before timing out keeps the observations and the incomplete verdict", async () => {
  const addresses = ["192.0.2.7", "2001:db8::7"];
  class Peer {
    createDataChannel() { return { close() {} }; }
    async createOffer() { return {}; }
    async setLocalDescription() {
      for (const address of addresses) this.onicecandidate({ candidate: { type: "srflx", protocol: "udp", address } });
      // Gathering on another interface never completes.
    }
    close() {}
  }
  const { view } = protectedSetup(({ signal }) => probeWebRtc({ PeerConnection: Peer, signal, timeoutMs: 10 }));
  await view.actions["diagnostic-udp"]();
  const hidden = view.render();
  assert.match(hidden, /still observed a UDP exit/u);
  assert.match(hidden, /UDP check timed out\. Verification is incomplete\./u);
  assert.doesNotMatch(hidden, /as expected|No public UDP candidate/u);
  for (const address of addresses) assert.ok(!hidden.includes(address));
  view.actions["diagnostic-hide"]();
  for (const address of addresses) assert.ok(view.render().includes(address));
});

test("a candidate limit preserves the bounded observations and the reason gathering stopped", async () => {
  let peer;
  class Peer {
    constructor() { peer = this; }
    createDataChannel() { return { close() {} }; }
    async createOffer() { return {}; }
    async setLocalDescription() {}
    close() {}
  }
  const check = probeWebRtc({ PeerConnection: Peer });
  const addresses = Array.from({ length: 9 }, (_, i) => `192.0.2.${i + 1}`);
  for (const address of [...addresses.slice(0, 8), addresses[0], addresses[8]]) {
    peer.onicecandidate({ candidate: { type: "srflx", protocol: "udp", address } });
  }
  assert.deepEqual(await check, { status: "failed", reason: "response_too_large", addresses: addresses.slice(0, 8) });
});

testInEnglish("a UDP exit observed under WebRTC leak protection is reported as a packet outside the tunnel", async () => {
  const { state, view } = protectedSetup(async () => ({ status: "observed", addresses: ["198.51.100.1"] }));
  await view.actions["diagnostic-udp"]();
  const html = view.render();
  assert.match(html, /<p class="diagnostic-attention">WebRTC leak protection is on, but this window still observed a UDP exit\. STUN may have left outside TUN\.<\/p>/u);
  // The note belongs to the measurement: a later change of state does not rewrite it.
  state.toggles.webrtcLeakProtection = false;
  assert.match(view.render(), /still observed a UDP exit/u);
  // Without the protection an observed exit carries no such note.
  const plain = setup(async () => report(), async () => ({ status: "observed", addresses: ["198.51.100.1"] }));
  await plain.view.actions["diagnostic-udp"]();
  assert.doesNotMatch(plain.view.render(), /still observed a UDP exit/u);
});

testInEnglish("Windows cannot compare HTTPS and UDP across physical route changes", async () => {
  let revision = 1;
  const { state, view } = setup(
    async () => report(),
    async () => ({ status: "observed", addresses: ["198.51.100.1"] }),
    () => revision,
  );
  state.payload = { product: { operating_system: "windows" } };
  await view.actions["diagnostic-run"]();
  revision++;
  await view.actions["diagnostic-udp"]();
  assert.match(view.render(), /No comparable HTTPS result/u);
  assert.doesNotMatch(view.render(), /Observed UDP and HTTPS exits match/u);
});

testInEnglish("Windows shows dual-stack DNS observations only on a stable network", async () => {
  const resolvers = [
    { ip: "198.51.100.20", country: "GB", asn: "AS64500" },
    { ip: "2001:db8::20", country: null, asn: null },
  ];
  for (const changes of [0, 1, 2]) {
    let revision = 0;
    const { state, view } = setup(async (command) => {
      assert.equal(command, "connection_dns_check");
      revision += changes;
      return { observed_at_ms: 1793836800000, resolvers, lookup_failures: 0 };
    }, undefined, () => revision);
    state.payload = { product: { operating_system: "windows" } };
    await view.actions["diagnostic-dns"]();
    for (const { ip } of resolvers) assert.ok(!view.render().includes(ip));
    view.actions["diagnostic-hide"]();
    const visible = view.render();
    for (const { ip } of resolvers) assert.equal(visible.includes(ip), changes === 0);
    assert.equal(visible.includes("network configuration changed"), changes !== 0);
  }
});

testInEnglish("cancelling during the first route observation never starts the HTTPS request", async () => {
  const boundary = Promise.withResolvers();
  const calls = [];
  const { view } = setup((command) => calls.push(command), undefined, () => boundary.promise);
  const pending = view.actions["diagnostic-run"]();
  await view.actions["diagnostic-cancel"]();
  boundary.resolve(7);
  await pending;
  assert.deepEqual(calls, ["cancel_connection_diagnostics"]);
  assert.match(view.render(), /Cancelled/u);
});
