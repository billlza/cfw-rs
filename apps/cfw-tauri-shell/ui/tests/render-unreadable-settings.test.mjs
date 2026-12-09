// Saved settings that cannot be read, as the dashboard meets them. Here the
// preferences cannot be read at startup: the dashboard opens on their
// defaults in the language of the system instead of stopping, holds their
// controls with the reason, and offers their replacement on General and
// Settings. A replacement reads again what it changed.
import assert from "node:assert/strict";
import test from "node:test";
import { UNREADABLE_PREFERENCES as REASON } from "./support/startup-preferences.mjs";

process.env.CFM_TEST_STARTUP_PREFERENCES = "unreadable";
const {
  appModule, bootstrapFailed, bootstrapReady, glassRoot, interactiveElement, invocationDetails,
  querySelectorAllElements, renderPage, responses, state,
} = await import("./support/render-harness.mjs");

const keptAs = (file) => `${file}.unreadable-20261130T005320Z`;

test("preferences that cannot be read at startup open the dashboard on their defaults with the reason", async () => {
  assert.equal(bootstrapReady, true, "the dashboard was shown");
  assert.equal(bootstrapFailed, false);
  assert.equal(state.settingsUnavailableReason, `The saved preferences cannot be read: ${REASON}`);
  assert.equal(state.settingsSnapshot.persisted, false);
  // The startup asked for no Login Item status of preferences it did not read.
  assert.deepEqual(invocationDetails.filter(({ command }) => command === "read_settings_snapshot").map(({ args }) => args),
    [{ includeLoginItemStatus: false }]);
  // The rest of the startup went on.
  assert.ok(invocationDetails.some(({ command }) => command === "profiles_snapshot"));
  assert.ok(state.logs.some(({ level, message }) => level === "error" && message === state.settingsUnavailableReason));

  const general = await renderPage("general");
  assert.match(general, /Saved settings cannot be read/u);
  assert.ok(general.includes(REASON));
  assert.match(general, /data-replace-unreadable-settings="preferences"/u);
  const settings = await renderPage("settings");
  assert.match(settings, /data-replace-unreadable-settings="preferences"/u);
  assert.match(settings, /Preferences unavailable/u);
  assert.match(settings, /data-action="save-settings" disabled/u);
});

/// Replaces `file` as the user does: Replace on the page that shows it, then
/// Replace in its dialog. The answer is what the page asked of the host from
/// the replacement on.
async function replace(page, file, kept) {
  const pressed = interactiveElement();
  pressed.dataset.replaceUnreadableSettings = file;
  const confirm = interactiveElement();
  querySelectorAllElements.set("[data-replace-unreadable-settings]", [pressed]);
  querySelectorAllElements.set("[data-glass-replace-unreadable-confirm]", [confirm]);
  await renderPage(page);
  await pressed.trigger("click");
  assert.deepEqual(state.glassDialog?.file, file);
  assert.match(glassRoot.innerHTML, /data-glass-replace-unreadable-confirm/u);
  responses.replace_unreadable_settings = (args) => ({ file: args.file, kept_as: kept });
  const asked = invocationDetails.length;
  await confirm.trigger("click");
  querySelectorAllElements.delete("[data-replace-unreadable-settings]");
  querySelectorAllElements.delete("[data-glass-replace-unreadable-confirm]");
  return invocationDetails.slice(asked).map(({ command }) => command);
}

test("a replacement of the preferences reads them and the list again and ends the hold", async () => {
  // The harness answers the preferences again once the startup has ended.
  responses.read_unreadable_settings = [];
  const asked = await replace("general", "preferences", keptAs("cfw-preferences.json"));
  assert.deepEqual(asked.toSorted(), ["read_settings_snapshot", "read_unreadable_settings", "replace_unreadable_settings"]);
  assert.equal(state.settingsUnavailableReason, null);
  assert.equal(state.settingsSnapshot.persisted, true);
  assert.equal(state.glassDialog, null);
  assert.ok(state.logs.some(({ message }) => message.includes(`kept beside them as ${keptAs("cfw-preferences.json")}`)));
  assert.doesNotMatch(await renderPage("general"), /Saved settings cannot be read/u);
});

test("a replacement of another file reads again what shows its settings", async () => {
  const left = new Set(["network", "subscription_updates", "automation"]);
  responses.read_unreadable_settings = () => [...left].map((file) => ({ file, reason: "settings schema version is unsupported: 2", replaceable: true }));
  await appModule.handleAction("reload-settings");
  assert.deepEqual(state.unreadableSettings.files.map(({ file }) => file), ["network", "subscription_updates", "automation"]);
  const replaced = async (file, kept) => {
    left.delete(file);
    return replace("settings", file, kept);
  };

  // The engine may start again, and the form shows the defaults.
  const network = await replaced("network", keptAs("cfw-runtime-settings.json"));
  assert.ok(network.includes("engine_snapshot"), network.join());
  assert.ok(network.includes("read_runtime_settings_snapshot"), network.join());
  assert.ok(!network.includes("subscription_updates"));
  const updates = await replaced("subscription_updates", keptAs("cfw-subscription-settings.json"));
  assert.deepEqual(updates.toSorted(), ["read_unreadable_settings", "replace_unreadable_settings", "subscription_updates"]);
  // Nothing on the page shows the automation settings: their form reads them
  // as it opens.
  const automation = await replaced("automation", keptAs("cfw-automation-settings.json"));
  assert.deepEqual(automation.toSorted(), ["read_unreadable_settings", "replace_unreadable_settings"]);
  assert.deepEqual(state.unreadableSettings, { files: [], error: null });
  assert.equal(state.glassDialog, null);
});

test("a reload of the dashboard checks the files again", async () => {
  responses.read_unreadable_settings = [{ file: "automation", reason: "settings schema version is unsupported: 2", replaceable: true }];
  await appModule.handleAction("reload-dashboard");
  assert.deepEqual(state.unreadableSettings.files.map(({ file }) => file), ["automation"]);
  assert.match(await renderPage("general"), /data-replace-unreadable-settings="automation"/u);
});
