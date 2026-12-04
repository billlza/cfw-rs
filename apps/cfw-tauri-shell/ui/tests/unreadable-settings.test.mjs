// Saved settings that cannot be read: the list the host gives, the notice of
// General and Settings, the replacement the user confirms in its dialog, and
// preferences that cannot be read, which hold their controls instead of
// failing what read them.
import { dom, element, host, settle, spy } from "./support/fake-host.mjs";
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { state } from "../src/state.js";
import { escapeHtml } from "../src/text-format.js";
import { createSettingsController } from "../src/settings-controller.js";
import {
  createUnreadableSettings, renderUnreadableSettingsNotice, unreadableSettingsFrom,
} from "../src/unreadable-settings.js";
import { lastLog, messages, snapshotOf } from "./support/settings-engine-harness.mjs";
import { outcome } from "./support/outcome.mjs";

const INVALID_JSON = "settings JSON is invalid: expected value at line 1 column 2";
const LATER_SCHEMA = "settings schema version is unsupported: 2";
const SECOND_LINK = "settings file is not a private, user-owned regular single-link file";
const KEPT = "cfw-runtime-settings.json.unreadable-20261130T005320Z";

beforeEach(() => {
  state.unreadableSettings = { files: [], error: null };
});

/// The module with a reload of each file that records its calls, and the
/// overlay entry points it draws through.
function unreadable(overrides = {}) {
  const reload = {
    preferences: spy(async () => {}), network: spy(async () => {}),
    automation: spy(async () => {}), subscription_updates: spy(async () => {}),
  };
  const d = {
    renderPage: spy(), renderGlassOverlays: spy(),
    closeGlassDialog: spy((dialog) => { if (state.glassDialog === dialog) state.glassDialog = null; }),
    reload, ...overrides,
  };
  return { d, reload, settings: createUnreadableSettings(d) };
}

const listed = (...files) => files.map(([file, reason, replaceable = true]) => ({ file, reason, replaceable }));

/// A host answer that waits until the test gives it.
function held() {
  const answer = {};
  answer.promise = new Promise((resolve, reject) => Object.assign(answer, { resolve, reject }));
  return answer;
}

test("the list of the host is taken whole or refused whole", () => {
  assert.deepEqual(unreadableSettingsFrom([]), []);
  assert.deepEqual(
    unreadableSettingsFrom(listed(["preferences", INVALID_JSON], ["subscription_updates", SECOND_LINK, false])),
    listed(["preferences", INVALID_JSON], ["subscription_updates", SECOND_LINK, false]),
  );
  // A reason is shown and logged as any diagnostic is, without credentials.
  assert.deepEqual(unreadableSettingsFrom(listed(["network", "refused token=abc123"])),
    listed(["network", "refused token=[redacted]"]));
  for (const report of [
    null, {}, [null], listed(["window_state", INVALID_JSON]), listed(["__proto__", INVALID_JSON]),
    listed(["network", ""]), [{ file: "network", reason: 7, replaceable: true }],
    [{ file: "network", reason: LATER_SCHEMA, replaceable: "yes" }],
    listed(["network", LATER_SCHEMA], ["network", INVALID_JSON]),
  ]) {
    assert.throws(() => unreadableSettingsFrom(report), /unreadable settings report is malformed/u, JSON.stringify(report));
  }
});

test("the notice names each file and why, and offers a replacement only where the file can be replaced", () => {
  assert.equal(renderUnreadableSettingsNotice(), "", "nothing is shown while every file can be read");
  state.unreadableSettings = {
    files: listed(["network", "refused <script>"], ["subscription_updates", SECOND_LINK, false]),
    error: null,
  };
  const notice = renderUnreadableSettingsNotice();
  assert.match(notice, /role="alert"/u);
  assert.match(notice, /Saved settings cannot be read/u);
  assert.match(notice, /Network settings/u);
  assert.match(notice, /Automatic subscription updates/u);
  assert.match(notice, /refused &lt;script&gt;/u);
  assert.doesNotMatch(notice, /<script>/u);
  assert.match(notice, /data-replace-unreadable-settings="network"/u);
  assert.doesNotMatch(notice, /data-replace-unreadable-settings="subscription_updates"/u);
  assert.match(notice, /Not replaced here: the read was refused for something other than what the file holds/u);
  // A failed check is shown as such, not as a list with nothing in it.
  state.unreadableSettings = { files: [], error: "settings store is locked" };
  const failed = renderUnreadableSettingsNotice();
  assert.match(failed, /Saved settings could not be checked/u);
  assert.match(failed, /settings store is locked/u);
  assert.doesNotMatch(failed, /data-replace-unreadable-settings/u);
});

test("the list is the answer to its last read, and a read that fails says so", async () => {
  const { settings } = unreadable();
  const first = held(), second = held();
  const answers = [first, second];
  host.respond("read_unreadable_settings", () => answers.shift().promise);
  const firstRead = settings.load();
  const secondRead = settings.load();
  second.resolve(listed(["automation", INVALID_JSON]));
  await secondRead;
  first.resolve(listed(["network", LATER_SCHEMA]));
  await firstRead;
  assert.deepEqual(state.unreadableSettings, { files: listed(["automation", INVALID_JSON]), error: null });

  host.respond("read_unreadable_settings", new Error("settings store is locked"));
  await settings.load();
  assert.deepEqual(state.unreadableSettings, { files: [], error: "settings store is locked" });
  assert.deepEqual([lastLog().level, lastLog().message], ["error", "Saved settings could not be checked: settings store is locked"]);
  // A malformed list is refused as a failed read is.
  host.respond("read_unreadable_settings", [{ file: "network" }]);
  await settings.load();
  assert.deepEqual(state.unreadableSettings, { files: [], error: "unreadable settings report is malformed" });
  // A failed read that an earlier one answers after is not undone by it.
  const late = held();
  host.respond("read_unreadable_settings", () => late.promise);
  const lateRead = settings.load();
  host.respond("read_unreadable_settings", new Error("settings store is locked"));
  await settings.load();
  late.resolve([]);
  await lateRead;
  assert.equal(state.unreadableSettings.error, "settings store is locked");
  // Nor is a list by an earlier read that fails after it.
  const failing = held();
  host.respond("read_unreadable_settings", () => failing.promise);
  const failingRead = settings.load();
  host.respond("read_unreadable_settings", listed(["network", LATER_SCHEMA]));
  await settings.load();
  const logged = state.logs.length;
  failing.reject(new Error("an older refusal"));
  await failingRead;
  assert.deepEqual(state.unreadableSettings, { files: listed(["network", LATER_SCHEMA]), error: null });
  assert.equal(state.logs.length, logged, "an overtaken failure is not logged");
});

test("the migration handoff window does not ask for the list", async () => {
  const { settings } = unreadable();
  state.migrationHandoff = true;
  await settings.load();
  assert.deepEqual(host.commands(), []);
  assert.deepEqual(state.unreadableSettings, { files: [], error: null });
});

test("every file has a reload, or the module is not made", () => {
  for (const file of ["preferences", "network", "automation", "subscription_updates"]) {
    const reload = { preferences() {}, network() {}, automation() {}, subscription_updates() {} };
    delete reload[file];
    assert.throws(() => unreadable({ reload }), new RegExp(`unreadable settings ${file} have no reload`, "u"));
  }
});

/// The Replace button of `file` on the page, bound as the page binds it.
function replaceButton(settings, file) {
  const button = element("button", { dataset: { replaceUnreadableSettings: file } });
  dom.setAll("[data-replace-unreadable-settings]", [button]);
  settings.bindPage();
  return button;
}

test("Replace opens the dialog of a file that can be replaced, and of no other", async () => {
  const { d, settings } = unreadable();
  state.unreadableSettings = { files: listed(["network", LATER_SCHEMA], ["automation", SECOND_LINK, false]), error: null };
  await replaceButton(settings, "automation").fire("click");
  assert.equal(state.glassDialog, null);
  await replaceButton(settings, "preferences").fire("click");
  assert.equal(state.glassDialog, null);
  assert.equal(d.renderGlassOverlays.count(), 0);
  const pressed = await replaceButton(settings, "network").fire("click");
  assert.equal(pressed.defaultPrevented, true);
  assert.deepEqual(state.glassDialog, { kind: "replace-unreadable-settings", file: "network", reason: LATER_SCHEMA });
  assert.equal(d.renderGlassOverlays.count(), 1);
});

test("the dialog says what cannot be read, why and what a replacement changes, alike in the panel and the page", () => {
  const { settings } = unreadable();
  const replacements = {
    preferences: /Start at Login keeps the registration that the system reports/u,
    network: /the core can start again\. Settings already in use stay in use until the defaults are applied\./u,
    automation: /Global shortcuts and network rules are cleared/u,
    subscription_updates: /Automatic subscription updates are turned off/u,
  };
  for (const [file, replacement] of Object.entries(replacements)) {
    const dialog = { kind: "replace-unreadable-settings", file, reason: "refused <b>" };
    const prompt = settings.dialogs.prompt(dialog);
    assert.match(prompt.message, /cannot be read: refused <b>/u);
    assert.match(prompt.message, replacement);
    assert.match(prompt.message, /kept in its folder under a new name/u);
    assert.deepEqual(prompt.buttons.map(({ id, role }) => [id, role]), [["cancel", "cancel"], ["confirm", "destructive"]]);
    const markup = settings.dialogs.render(dialog, null, prompt);
    assert.equal(markup.match(/<p class="glass-dialog-copy">/gu).length, 2, "one paragraph for each part of the message");
    assert.match(markup, /refused &lt;b&gt;/u);
    assert.match(markup, /data-glass-replace-unreadable-confirm/u);
    assert.ok(markup.includes(`<h3>${escapeHtml(prompt.title)}</h3>`), markup);
  }
  assert.equal(settings.dialogs.prompt({ file: "network", reason: LATER_SCHEMA }).title, "Replace Network settings?");
  assert.deepEqual(settings.dialogs.kinds, ["replace-unreadable-settings"]);
});

/// Opens the dialog of `file` as Replace does, and returns it.
function openDialog(file, reason = INVALID_JSON) {
  state.unreadableSettings = { files: listed([file, reason]), error: null };
  state.glassDialog = { kind: "replace-unreadable-settings", file, reason };
  return state.glassDialog;
}

test("a confirmed replacement reads what it changed and the list again, closes its dialog and says where the file is kept", async () => {
  const { d, reload, settings } = unreadable();
  const dialog = openDialog("network", LATER_SCHEMA);
  host.respond("replace_unreadable_settings", ({ file }) => ({ file, kept_as: KEPT }));
  host.respond("read_unreadable_settings", []);
  await settings.dialogs.prompt(dialog).buttons[1].activate();
  assert.deepEqual(host.calls.map(({ command, args }) => [command, args]),
    [["replace_unreadable_settings", { file: "network" }], ["read_unreadable_settings", {}]]);
  assert.equal(reload.network.count(), 1);
  assert.deepEqual([reload.preferences, reload.automation, reload.subscription_updates].map((read) => read.count()), [0, 0, 0]);
  assert.deepEqual(state.unreadableSettings, { files: [], error: null });
  assert.deepEqual(d.closeGlassDialog.calls, [[dialog]]);
  assert.equal(state.glassDialog, null);
  assert.deepEqual([lastLog().level, lastLog().message], ["warning",
    `Network settings were replaced with their defaults. The file that could not be read is kept beside them as ${KEPT}.`]);
  assert.equal(d.renderPage.count(), 1);
});

test("the page dialog's Replace confirms the dialog that is open", async () => {
  const { settings } = unreadable();
  const dialog = openDialog("automation");
  host.respond("replace_unreadable_settings", ({ file }) => ({ file, kept_as: "cfw-automation-settings.json.unreadable-20261130T005320Z" }));
  host.respond("read_unreadable_settings", []);
  const confirm = element("button");
  dom.setAll("[data-glass-replace-unreadable-confirm]", [confirm]);
  settings.dialogs.bind();
  const pressed = await confirm.fire("click");
  assert.equal(pressed.defaultPrevented, true);
  assert.equal(pressed.propagationStopped, true);
  assert.deepEqual(host.argsOf("replace_unreadable_settings"), [{ file: "automation" }]);
  assert.notEqual(state.glassDialog, dialog);
});

test("a refused replacement keeps its dialog while the file can still be replaced, and closes it once it cannot", async () => {
  const { d, reload, settings } = unreadable();
  const dialog = openDialog("preferences");
  host.respond("replace_unreadable_settings", new Error("the Login Item state was not read; the preferences were not replaced"));
  host.respond("read_unreadable_settings", listed(["preferences", INVALID_JSON]));
  await settings.dialogs.prompt(dialog).buttons[1].activate();
  assert.equal(state.glassDialog, dialog);
  assert.equal(d.closeGlassDialog.count(), 0);
  assert.deepEqual([lastLog().level, lastLog().message], ["error",
    "Replacing Preferences failed: the Login Item state was not read; the preferences were not replaced"]);
  // The preferences are read again all the same: the file may have been
  // repaired or replaced meanwhile.
  assert.equal(reload.preferences.count(), 1);
  // Repaired by hand meanwhile: nothing is left to replace, and the dialog
  // closes as the list no longer has the file.
  host.respond("replace_unreadable_settings", new Error("the settings file can be read, or there is none, so nothing was replaced"));
  host.respond("read_unreadable_settings", []);
  await settings.dialogs.prompt(dialog).buttons[1].activate();
  assert.deepEqual(d.closeGlassDialog.calls, [[dialog]]);
  assert.equal(state.glassDialog, null);
  assert.equal(reload.preferences.count(), 2);
  // An answer of another shape is a failure, and what the host did is read.
  const later = openDialog("subscription_updates");
  host.respond("replace_unreadable_settings", { file: "network", kept_as: KEPT });
  host.respond("read_unreadable_settings", []);
  await settings.dialogs.prompt(later).buttons[1].activate();
  assert.equal(lastLog().message, "Replacing Automatic subscription updates failed: settings replacement answer is malformed");
  assert.equal(reload.subscription_updates.count(), 1);
  assert.equal(state.glassDialog, null);
});

test("a second press while a replacement is under way asks for nothing more", async () => {
  const { settings } = unreadable();
  const dialog = openDialog("network", LATER_SCHEMA);
  const answer = held();
  host.respond("replace_unreadable_settings", () => answer.promise);
  host.respond("read_unreadable_settings", listed(["network", LATER_SCHEMA]));
  const confirm = settings.dialogs.prompt(dialog).buttons[1];
  const first = confirm.activate();
  assert.equal(await outcome(confirm.activate()), undefined, "the second press ends at once");
  assert.deepEqual(host.commands(), ["replace_unreadable_settings"]);
  answer.reject(new Error("settings store is locked"));
  assert.equal(await outcome(first), undefined, "the first press ends with its answer");
  // Once it has ended, the dialog that stays open asks again.
  host.respond("replace_unreadable_settings", ({ file }) => ({ file, kept_as: KEPT }));
  host.respond("read_unreadable_settings", []);
  await confirm.activate();
  assert.equal(host.argsOf("replace_unreadable_settings").length, 2);
  assert.equal(state.glassDialog, null);
});

/// The settings controller with collaborators that record their calls.
function preferencesController() {
  const d = { windowGlass: { refresh: spy() }, renderPage: spy(), renderGlassOverlays: spy(), loadProfilesSnapshot: spy(async () => true),
    runtimeSettingsUI: { reload: spy(async () => false) }, closeGlassDialog: spy(), loadUnreadableSettings: spy(async () => {}) };
  return { d, settings: createSettingsController(d) };
}

test("preferences that cannot be read hold their controls with the reason, and have no Login Item status to read", async () => {
  const { d, settings } = preferencesController();
  state.settingsSnapshot = snapshotOf({ theme: "dark", silent_start: true });
  host.respond("read_settings_snapshot", new Error(INVALID_JSON));
  assert.equal(await settings.loadPreferences(false), null);
  assert.deepEqual(host.argsOf("read_settings_snapshot"), [{ includeLoginItemStatus: false }]);
  assert.equal(state.settingsUnavailableReason, `The saved preferences cannot be read: ${INVALID_JSON}`);
  assert.equal(state.settingsSnapshot.persisted, false, "the controls show the defaults");
  assert.equal(state.toggles.silentStart, false);
  assert.deepEqual([lastLog().level, lastLog().message], ["error", state.settingsUnavailableReason]);
  // The startup asks for no Login Item status of preferences it did not read.
  await settings.refreshStartupLoginItemStatus(null);
  await settle();
  assert.equal(host.argsOf("read_settings_snapshot").length, 1);
  assert.equal(d.renderPage.count(), 0);
  // Preferences that can be read again end the hold.
  host.respond("read_settings_snapshot", snapshotOf({ theme: "light" }));
  assert.deepEqual(await settings.loadPreferences(), snapshotOf({ theme: "light" }));
  assert.equal(state.settingsUnavailableReason, null);
  assert.deepEqual(messages().filter((message) => message.startsWith("The saved preferences")).length, 1);
});
