// A change of one setting on a page: a switch of the saved preferences, the
// log level or turning LAN sharing off. It is sent to the host as it is made,
// with nothing read before it: the host counts it among the changes of the
// network mode from then on and reads the saved settings for it, so a
// start asked for meanwhile keeps its retries, and an update that holds the
// profiles refuses nothing of it. A read of the page before it would have
// left both to the order of that read. While the page holds the controls of
// these settings, the click is refused with the reason they are held for and
// sends nothing.
import { testInEnglish } from "./support/english-messages.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRuntimeSettingsUI, savedSettingsNotInForce } from "../src/runtime-settings.js";
import { outcome } from "./support/outcome.mjs";

const RUNNING = Object.freeze({ mixed_port: 7890, log_level: "info", tunnel_mtu: 1500, ipv6_dns_enabled: true, lan_proxy: null,
  mainland_china_direct: false, dns_leak_protection: true, webrtc_leak_protection: false, tcp_concurrency: true });
const SAVED = Object.freeze({ preferred_mixed_port: null, log_level: "info", tunnel_mtu: 1500, allow_lan: false, lan_proxy: null, dns_leak_protection: true });
// The file as something else left it: the protection gone.
const RESTORED = Object.freeze({ preferred_mixed_port: null, log_level: "info", tunnel_mtu: 1500, allow_lan: false, lan_proxy: null });
const snapshot = (settings, revision, inForce, effective = RUNNING) => ({
  tunnel_mtu_limits: { minimum: 1280, maximum: 1500 }, settings: structuredClone(settings), revision,
  effective: structuredClone(effective), in_force: inForce, saved_ipv6_dns_enabled: true, change_refused: null,
});
const BUSY = "profile repository remained busy for 3 seconds";
const SWITCHES = Object.freeze([
  ["toggleIPv6DNS", "ipv6_dns_enabled", "ipv6DNS"],
  ["toggleMainlandChinaDirect", "mainland_china_direct", "mainlandChinaDirect"],
  ["toggleDnsLeakProtection", "dns_leak_protection", "dnsLeakProtection"],
  ["toggleWebRtcLeakProtection", "webrtc_leak_protection", "webrtcLeakProtection"],
  ["toggleTcpConcurrency", "tcp_concurrency", "tcpConcurrency"],
]);
const settle = () => new Promise((resolve) => setImmediate(resolve));

/// The settings the host answers a change of one setting with: the saved ones
/// in force, with that change, which the engine now runs with.
function changed(command, args) {
  const settings = { ...SAVED };
  const effective = { ...RUNNING };
  if (command === "set_runtime_switch") {
    settings[args.setting] = args.enabled;
    effective[args.setting] = args.enabled;
  } else if (command === "set_log_level") {
    settings.log_level = args.level;
    effective.log_level = args.level;
  } else if (command === "set_allow_lan") {
    settings.allow_lan = args.enabled;
  } else if (command === "write_runtime_settings_snapshot") {
    return snapshot(args.settings, "written", true, { ...RUNNING, ...args.settings });
  } else {
    throw new Error(`no change of one setting: ${command}`);
  }
  return snapshot(settings, "changed", true, effective);
}

/// A page whose host records every call in order. It answers a read with
/// `host.read()` and a change with `host.change(command, args)`, which a test
/// may replace.
function page() {
  const state = { toggles: {}, engineMutationBusy: false, migrationHandoff: false };
  const calls = [];
  const logs = [];
  const host = {
    read: () => Promise.resolve(snapshot(SAVED, "kept", true)),
    change: (command, args) => Promise.resolve(changed(command, args)),
  };
  const ui = createRuntimeSettingsUI({
    state,
    invoke: (command, args) => {
      calls.push(args === undefined ? [command] : [command, structuredClone(args)]);
      return command === "read_runtime_settings_snapshot" ? host.read() : host.change(command, args);
    },
    appendLog: (level, _source, message) => { logs.push(`${level}: ${message}`); },
    renderPage() {}, refreshRuntime() {}, dismissOtherDialogs() {}, otherDialogOpen: () => false,
  });
  return { state, calls, logs, host, ui };
}

/// A page that has read saved settings in force, with nothing called since.
async function inForce() {
  const shown = page();
  assert.equal(await shown.ui.load(), true);
  shown.calls.length = 0;
  return shown;
}

/// Chooses `level` in the log level of the page, as its select does.
async function chooseLogLevel(ui, level) {
  const original = globalThis.document;
  let choose;
  globalThis.document = { querySelectorAll: (selector) => (selector === "[data-runtime-log-level]"
    ? [{ value: level, addEventListener: (_event, listener) => { choose = listener; } }] : []) };
  try {
    ui.bindPage();
    await choose();
  } finally {
    if (original === undefined) delete globalThis.document;
    else globalThis.document = original;
  }
}

test("each switch sends its change to the host as it is clicked, and reads nothing first", async () => {
  for (const [toggle, setting, shown] of SWITCHES) {
    for (const enabled of [false, true]) {
      const { state, calls, ui } = await inForce();
      assert.equal(await ui[toggle](enabled), true, toggle);
      assert.deepEqual(calls, [["set_runtime_switch", { setting, enabled }]], toggle);
      assert.equal(state.toggles[shown], enabled, toggle);
    }
  }
});

test("turning LAN sharing off and choosing a log level send their change as they are made", async () => {
  const off = await inForce();
  assert.equal(await off.ui.toggleLAN(false), true);
  assert.deepEqual(off.calls, [["set_allow_lan", { enabled: false }]]);
  const louder = await inForce();
  await chooseLogLevel(louder.ui, "debug");
  assert.deepEqual(louder.calls, [["set_log_level", { level: "debug" }]]);
  assert.equal(louder.state.logLevel, "debug");
  assert.deepEqual(louder.logs.filter((line) => line.startsWith("error")), []);
});

test("a click is sent while an update holds the profiles, which a read of the page waits for and fails on", async () => {
  const { calls, logs, host, ui } = await inForce();
  host.read = () => Promise.reject(new Error(BUSY));
  assert.equal(await ui.toggleMainlandChinaDirect(true), true);
  assert.deepEqual(calls, [["set_runtime_switch", { setting: "mainland_china_direct", enabled: true }]]);
  assert.deepEqual(logs.filter((line) => line.startsWith("error")), []);
});

test("the switches of the modes are held from the click until its change has ended", async () => {
  const { state, host, ui } = await inForce();
  let answer;
  host.change = (command, args) => new Promise((resolve) => { answer = () => resolve(changed(command, args)); });
  const clicked = ui.toggleDnsLeakProtection(false);
  assert.equal(state.engineMutationBusy, true, "held as the click is made");
  await settle();
  assert.equal(state.engineMutationBusy, true, "held while the host makes the change");
  answer();
  assert.equal(await clicked, true);
  assert.equal(state.engineMutationBusy, false);
});

testInEnglish("a click while the page holds the controls sends nothing and gives the reason they are held for", async () => {
  const notInForce = page();
  notInForce.host.read = () => Promise.resolve(snapshot(RESTORED, "restored", false));
  assert.equal(await notInForce.ui.load(), true);
  const failed = page();
  failed.host.read = () => Promise.reject(new Error("the settings file could not be read"));
  assert.equal(await failed.ui.load(), false);
  // Saved settings that no change can be made of, as while a legacy cleanup is pending.
  const refused = page();
  refused.host.read = () => Promise.resolve({ ...snapshot(RESTORED, "restored", false), change_refused: "a legacy cleanup is pending" });
  assert.equal(await refused.ui.load(), true);
  const unread = page();
  for (const [held, reason] of [
    [notInForce, savedSettingsNotInForce()],
    [refused, "a legacy cleanup is pending"],
    [failed, "the settings file could not be read"],
    [unread, "Network settings are loading"],
  ]) {
    held.calls.length = 0;
    await assert.rejects(held.ui.toggleWebRtcLeakProtection(true), new Error(reason));
    await assert.rejects(held.ui.toggleLAN(false), new Error(reason));
    await chooseLogLevel(held.ui, "debug");
    assert.deepEqual(held.calls, [], reason);
    assert.equal(held.state.engineMutationBusy, false, reason);
    assert.deepEqual(held.logs.filter((line) => line.startsWith("error")).slice(-1), [`error: ${reason}`], reason);
  }
});

test("a refresh that is under way as a switch is clicked takes nothing from the click", async () => {
  const { calls, host, ui } = await inForce();
  let answer;
  host.read = () => new Promise((resolve) => { answer = () => resolve(snapshot(RESTORED, "restored", false)); });
  const refreshed = ui.load();
  assert.equal(await outcome(ui.toggleDnsLeakProtection(false)), true, "sent while the refresh is under way");
  assert.deepEqual(calls, [["read_runtime_settings_snapshot"], ["set_runtime_switch", { setting: "dns_leak_protection", enabled: false }]]);
  // The refresh was asked before the change ended, and its answer is not shown.
  answer();
  assert.equal(await outcome(refreshed), false);
});

test("the host takes each change by the names the page sends it with", async () => {
  const toggles = await readFile(new URL("../../src/commands/toggles.rs", import.meta.url), "utf8");
  const takes = (command) => [...toggles.match(new RegExp(`pub\\(crate\\) async fn ${command}\\(([^)]*)\\)`, "u"))[1]
    .matchAll(/^\s*(\w+): (?!State<)/gmu)].map(([, name]) => name);
  assert.deepEqual(takes("set_runtime_switch"), ["setting", "enabled"]);
  assert.deepEqual(takes("set_allow_lan"), ["enabled"]);
  assert.deepEqual(takes("set_log_level"), ["level"]);
  // A switch by the name the settings snapshot has for it, as serde spells the variants.
  const settings = await readFile(new URL("../../src/commands/runtime_settings.rs", import.meta.url), "utf8");
  const [, variants] = settings.match(/#\[serde\(rename_all = "snake_case"\)\]\npub\(crate\) enum RuntimeSwitch \{\n([^}]*)\}/u);
  const names = variants.trim().split("\n").map((line) => line.trim().replace(/,$/u, "").replace(/(?<!^)([A-Z])/gu, "_$1").toLowerCase());
  assert.deepEqual(names, SWITCHES.map(([, setting]) => setting));
});

testInEnglish("a change the host refuses is logged with the host's reason, and the settings are read again", async () => {
  const refusal = "the saved network settings are not the ones in use";
  const { state, calls, logs, host, ui } = await inForce();
  host.change = () => Promise.reject(new Error(refusal));
  host.read = () => Promise.resolve(snapshot(RESTORED, "restored", false));
  assert.equal(await ui.toggleTcpConcurrency(false), false);
  assert.deepEqual(calls, [["set_runtime_switch", { setting: "tcp_concurrency", enabled: false }], ["read_runtime_settings_snapshot"]]);
  assert.deepEqual(logs.filter((line) => line.startsWith("error")), [`error: Runtime settings were not applied: ${refusal}`]);
  assert.deepEqual([state.runtimeSettings.revision, state.runtimeSettings.in_force, state.engineMutationBusy], ["restored", false, false]);
});
