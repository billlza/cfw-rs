import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { UI_COMMANDS, UI_EVENTS } from "../src/ipc.js";
import pageDefinitions from "../src/pages.json" with { type: "json" };
import { PAGES } from "../src/state.js";

const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const uiRoot = path.resolve(testDirectory, "..");
const shellRoot = path.resolve(uiRoot, "..");
const rustRoot = path.join(shellRoot, "src");

/// Commands permanently retired in 0.4.0. No dashboard source file may mention
/// one, in an invoke, a comment, or a leftover string.
const RETIRED_COMMANDS = [
  "open_external_url",
  "set_engine_mode",
  "reapply_runtime_config",
  "enable_service_mode",
  "service_mode_status",
  "install_helper_service",
  "uninstall_helper_service",
  "start_core",
  "stop_core",
  "install_pinned_mihomo_core",
  "install_pinned_clash_rs_core",
  "install_latest_mihomo_core",
  "install_core_from_url",
  "provision_core_binary",
  "kernel_compare_report",
  "run_child_process",
  "run_tray_script",
  "core_status",
  "set_ipv6",
];

/// Events the webview itself emits. Everything else must be emitted by this
/// application's Rust sources.
const WEBVIEW_EVENTS = new Set(["tauri://drag-drop"]);

function filesUnder(root, extension) {
  const found = [];
  for (const entry of readdirSync(root)) {
    const candidate = path.join(root, entry);
    if (statSync(candidate).isDirectory()) {
      found.push(...filesUnder(candidate, extension));
    } else if (candidate.endsWith(extension)) {
      found.push(candidate);
    }
  }
  return found;
}

function readAll(files) {
  return files.map((file) => ({ file, source: readFileSync(file, "utf8") }));
}

const dashboardSources = readAll(filesUnder(path.join(uiRoot, "src"), ".js"));
const dashboardMarkup = readAll([path.join(uiRoot, "index.html")]);
const rustSources = readAll(filesUnder(rustRoot, ".rs"));
// This renderer is a compatibility reference. Production uses the native
// router and never exposes a browser or its debugging command.
const router = readFileSync(path.join(rustRoot, "router.rs"), "utf8");
const desktop = path.join(shellRoot, "../../native/desktop");
const swift = readAll(filesUnder(path.join(desktop, "macos"), ".swift")).map(({ source }) => source).join("\n");
const winui = [".cpp", ".inl"].flatMap((ext) => readAll(filesUnder(path.join(desktop, "windows"), ext)))
  .map(({ source }) => source).join("\n");
const controls = new Map([
  ["runtime_settings", ["struct NetworkForm:", "void Shell::networkForm("]],
  ["general_switches", ["struct EngineToggle:", "ToggleSwitch toggle("]],
  ["prompt_dialog", [".confirmationDialog(", "void Shell::present("]],
  ["window_glass", ["struct DesktopView:", "workspaceFrame.Background("]],
  ["profile_menu", [".contextMenu { profileActions", "void Shell::profileActions("]],
]);
const presentation = new Set();
for (const key of controls.keys()) {
  const names = key === "general_switches"
    ? ["sync_native_general_switches", "focus_native_general_switch", "dismiss_native_general_switches"]
    : ["present", "update", "dismiss"].map((verb) => verb + "_native_" + key);
  for (const name of names) presentation.add(name);
}

function handlerCommands() {
  const start = router.indexOf("    match cmd {");
  const end = router.indexOf('_ => Err("unsupported native command".into())', start);
  assert.ok(start >= 0 && end > start, "native router must have an explicit default refusal");
  const arms = [...router.slice(start, end).matchAll(/^ {8}"([a-z0-9_]+)" =>/gmu)].map((match) => match[1]);
  const early = [...router.matchAll(/^ {4}if cmd == "([a-z0-9_]+)" /gmu)].map((match) => match[1]);
  assert.deepEqual(early.sort(), ["geometry", "hidden", "reopen"]);
  return new Set([...arms, ...early]);
}

test("legacy presentation commands have native owners and no callable web shim", () => {
  const handlers = handlerCommands();
  for (const [key, [mac, windows]] of controls) {
    assert.ok(swift.includes(mac), "missing SwiftUI owner for " + key);
    assert.ok(winui.includes(windows), "missing WinUI owner for " + key);
  }
  assert.equal(presentation.size, 15);
  for (const name of presentation) {
    assert.ok(UI_COMMANDS.includes(name), "missing reference command " + name);
    assert.equal(handlers.has(name), false, "obsolete presentation IPC " + name);
  }
  assert.equal(handlers.has("toggle_devtools"), false);
  assert.equal(UI_COMMANDS.includes("toggle_devtools"), false);
});

function covered(command, handlers) {
  return handlers.has(command) || presentation.has(command);
}

function emittedEvents() {
  const events = new Set();
  for (const { source } of rustSources) {
    for (const match of source.matchAll(/"(cfw:\/\/[a-z-]+)"/gu)) events.add(match[1]);
  }
  return events;
}

function dashboardMatches(pattern) {
  const found = new Map();
  for (const { file, source } of dashboardSources) {
    for (const match of source.matchAll(pattern)) {
      const existing = found.get(match[1]) ?? [];
      existing.push(path.relative(uiRoot, file));
      found.set(match[1], existing);
    }
  }
  return found;
}

const invoked = dashboardMatches(/invoke(?:ProfileChange)?\("([a-z0-9_]+)"/gu);
const listened = dashboardMatches(/listen\("([a-z][a-z0-9:/-]+)"/gu);

test("renderer pages are exactly the shared page contract", () => {
  assert.strictEqual(PAGES, pageDefinitions);
  assert.ok(PAGES.length > 0, "the renderer page contract must not be empty");
  for (const page of PAGES) {
    assert.deepEqual(Object.keys(page).sort(), ["id", "summary", "title"]);
    assert.match(page.id, /^[a-z0-9]+(?:-[a-z0-9]+)*$/u);
    assert.equal(typeof page.title, "string");
    assert.notEqual(page.title.trim(), "");
    assert.equal(typeof page.summary, "string");
    assert.notEqual(page.summary.trim(), "");
  }
  assert.equal(new Set(PAGES.map(({ id }) => id)).size, PAGES.length);
});

test("the native allowlist preserves the frozen product commands and covers the reference UI", () => {
  const handlers = handlerCommands();
  const baseline = JSON.parse(readFileSync(path.join(shellRoot, "../../docs/planning/0.5.0-command-baseline.json"), "utf8"));
  assert.ok(baseline.commands.includes("toggle_devtools"));
  const added = [
    "reconcile_startup_services", "recover_installation_identity", "restart_after_identity_recovery",
    "prepare_update_install", "cancel_update_install", "commit_update_install", "resolve_update_install",
    "read_profile_source_url", "copy_profile", "connection_diagnostics", "connection_network_revision",
    "connection_dns_check", "connection_ip_information", "cancel_connection_diagnostics",
    "subscription_updates", "set_subscription_update_interval", "set_runtime_switch",
    "read_unreadable_settings", "replace_unreadable_settings", "connection_udp_check",
    "inspect_connection", "close_previous_connections", "menu", "update_all_profiles", "geometry", "hidden", "reopen",
  ];
  const product = baseline.commands.filter((name) => name !== "toggle_devtools");
  assert.deepEqual([...handlers].sort(), [...product, ...added].sort(),
    "native handlers must exactly match the reviewed command surface");
  const missing = [...invoked.keys()].filter((command) => !covered(command, handlers));
  assert.deepEqual(missing, [], `dashboard invokes commands that do not exist: ${missing.join(", ")}`);
});

test("automatic cleanup belongs to WinUI and stays outside the reference renderer", () => {
  assert.ok(winui.includes('L"close_previous_connections"'));
  assert.equal(UI_COMMANDS.includes("close_previous_connections"), false);
  assert.equal(invoked.has("close_previous_connections"), false);
});

test("the invoke allowlist is exactly the set of commands the dashboard invokes", () => {
  const allowlist = new Set(UI_COMMANDS);
  const notAllowed = [...invoked.keys()].filter((command) => !allowlist.has(command)).sort();
  assert.deepEqual(notAllowed, [], `invoked without being allowlisted: ${notAllowed.join(", ")}`);
  const unused = [...allowlist].filter((command) => !invoked.has(command)).sort();
  assert.deepEqual(unused, [], `allowlisted but never invoked: ${unused.join(", ")}`);
});

test("the renderer cannot invoke internal engine transitions or arbitrary URLs", () => {
  assert.equal(handlerCommands().has("open_external_url"), false);
  assert.equal(handlerCommands().has("set_engine_mode"), false);
  assert.equal(handlerCommands().has("reapply_runtime_config"), false);
});

test("every reference command has a native owner or an admitted handler", () => {
  const handlers = handlerCommands();
  const missing = UI_COMMANDS.filter((command) => !covered(command, handlers));
  assert.deepEqual(missing, [], `allowlisted commands that do not exist: ${missing.join(", ")}`);
});

test("every event the dashboard listens for is actually emitted", () => {
  const emitted = emittedEvents();
  const missing = [...listened.keys()]
    .filter((event) => !WEBVIEW_EVENTS.has(event) && !emitted.has(event))
    .sort();
  assert.deepEqual(missing, [], `dashboard listens for events nothing emits: ${missing.join(", ")}`);
});

test("the listen allowlist is exactly the set of events the dashboard subscribes to", () => {
  const allowlist = new Set(UI_EVENTS);
  const notAllowed = [...listened.keys()].filter((event) => !allowlist.has(event)).sort();
  assert.deepEqual(notAllowed, [], `subscribed without being allowlisted: ${notAllowed.join(", ")}`);
  const unused = [...allowlist].filter((event) => !listened.has(event)).sort();
  assert.deepEqual(unused, [], `allowlisted but never subscribed: ${unused.join(", ")}`);
});

test("no retired command survives anywhere in the dashboard", () => {
  const offenders = [];
  for (const { file, source } of [...dashboardSources, ...dashboardMarkup]) {
    for (const command of RETIRED_COMMANDS) {
      if (source.includes(command)) offenders.push(`${path.relative(uiRoot, file)}: ${command}`);
    }
  }
  assert.deepEqual(offenders, [], `retired commands still referenced: ${offenders.join(", ")}`);
});

test("every rendered action has a handler", () => {
  const app = dashboardSources.map(({ source }) => source).join("\n");
  const rendered = new Set(
    [...app.matchAll(/data-action="([a-z0-9-]+)"/gu)].map((match) => match[1]),
  );
  // Handlers are action-table entries (`"name": async () => {`) or, in a
  // feature's own dispatcher, `action === "name"` comparisons.
  const handled = new Set([
    ...[...app.matchAll(/action === "([a-z0-9-]+)"/gu)].map((match) => match[1]),
    ...[...app.matchAll(/^ {2,}"([a-z0-9-]+)": (?:async )?\(/gmu)].map((match) => match[1]),
  ]);
  const dead = [...rendered].filter((action) => !handled.has(action)).sort();
  assert.deepEqual(dead, [], `rendered actions with no handler: ${dead.join(", ")}`);
});

test("every profile menu item has a handler", () => {
  const owners = dashboardSources.filter(({ source }) => source.includes("const PROFILE_MENU_ACTIONS = ["));
  assert.equal(owners.length, 1, "exactly one module declares the profile menu");
  const app = owners[0].source;
  const start = app.indexOf("const PROFILE_MENU_ACTIONS = [");
  const menuBlock = app.slice(start, app.indexOf("\n];", start));
  const items = [...menuBlock.matchAll(/\{ id: "([a-z-]+)"/gu)].map((match) => match[1]);
  assert.ok(items.length >= 10, "the profile context menu keeps its 0.3.5 item set");
  const handled = new Set([...app.matchAll(/case "([a-z-]+)":/gu)].map((match) => match[1]));
  const dead = items.filter((item) => !handled.has(item));
  assert.deepEqual(dead, [], `profile menu items with no handler: ${dead.join(", ")}`);
});

test("direct controller mutations are guarded by verified engine activity", () => {
  const guardedCommands = new Map([
    ["set_proxy_mode", 500],
    ["select_proxy", 800],
    ["close_connection", 700],
    ["dns_query", 700],
  ]);

  for (const [command, maximumDistance] of guardedCommands) {
    const owners = dashboardSources.filter(({ source }) => source.includes(`invoke("${command}"`));
    assert.equal(owners.length, 1, `${command} must be invoked from exactly one dashboard module`);
    const [source] = owners;
    const app = source.source;
    // select_proxy has a separate saved-profile path while Off; the final
    // invocation is the live controller mutation and still requires its guard.
    const invocation = command === "select_proxy"
      ? app.lastIndexOf(`invoke("${command}"`)
      : app.indexOf(`invoke("${command}"`);
    assert.notEqual(invocation, -1, `${command} must remain in the renderer contract`);
    const guard = app.lastIndexOf("controllerActionAllowed(", invocation);
    assert.ok(
      guard >= 0 && invocation - guard <= maximumDistance,
      `${command} must be guarded before the renderer can invoke it`,
    );
  }
});
