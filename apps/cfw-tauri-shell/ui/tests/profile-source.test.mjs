// A profile's subscription URL as the Profiles page knows it. A profile list
// never carries it, so a menu reads it once, and Settings saves it back with
// the profile's name. What is read is kept on the profile the list shows. A
// change being saved drops it, and a read of it waits for the change.
import { dom, element, host, settle, spy } from "./support/fake-host.mjs";
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { state } from "../src/state.js";
import { createProfileData } from "../src/profile-data.js";
import { createProfileDialogs } from "../src/profile-dialogs.js";
import { createProfileMenu } from "../src/profile-menu.js";

const OLD = "https://example.test/old";
const NEW = "https://example.test/new";
// The list as the host gives it once a change was saved. No profile is
// selected, so reading it reads no saved policy.
const LIST = { profiles: [
  { id: "work", name: "Office", source_kind: "subscription", active: false },
  { id: "home", name: "Home", source_kind: "local", active: false },
], invalid_profiles: [] };

beforeEach(() => {
  host.reset();
  dom.reset();
  state.payload = { product: { name: "Clash for Mac", operating_system: "macos" }, native_ui: {} };
  state.profiles = [
    { id: "work", name: "Work", active: false, sourceKind: "subscription", updated: "now" },
    { id: "home", name: "Home", active: false, sourceKind: "local", updated: "now" },
  ];
  state.invalidProfiles = [];
  state.glassDialog = null;
  state.profileContextMenu = null;
  state.logs = [];
  state.engine = { ...state.engine, active: false, state: "Off", desiredMode: "off" };
});

/// The profile data, the in-page menu and the dialogs as the page wires them,
/// and the Save button of a settings dialog open on "work".
function profilesPage() {
  const data = createProfileData({ cancelDelayTest: spy(), loadProvidersSnapshot: spy(async () => undefined),
    providerSelectionChanged: spy(), loadEngineStatus: spy(async () => true), loadRuntimeProjection: spy(async () => true) });
  const menu = createProfileMenu({ renderPage: spy(), renderGlassOverlays: spy(), resolveProfileSource: data.resolveProfileSource,
    selectProfileById: spy(), invokeProfileChange: spy(), loadProfilesSnapshot: data.loadProfilesSnapshot, openCredentialSetup: spy() });
  const dialogs = createProfileDialogs({ renderPage: spy(), renderGlassOverlays: spy(), closeGlassDialog: spy(),
    loadProfilesSnapshot: data.loadProfilesSnapshot, invokeProfileChange: spy(), saveProfileSource: data.saveProfileSource });
  const confirm = element("button", { dataset: { glassSettingsConfirm: "work" } });
  dom.setAll("[data-glass-settings-confirm]", [confirm]);
  dialogs.dialogs.bind();
  return { data, menu, dialogs, confirm };
}

const work = () => state.profiles.find(({ id }) => id === "work");
const settingsItem = (menu) => menu.renderInPageMenu().match(/<button[^>]*data-profile-menu="settings"[^>]*>/u)[0];

/// The markup of `dialog` as the page draws it, its URL field and its Save
/// button.
function drawn(dialogs, dialog) {
  const markup = dialogs.dialogs.render(dialog, work());
  return {
    markup,
    url: markup.match(/<input data-glass-settings-url[^>]*>/u)[0],
    save: markup.match(/<button[^>]*data-glass-settings-confirm[^>]*>/u)[0],
  };
}

/// Saves the settings dialog with `name` and `url` in its fields, while the
/// host holds its answer.
async function saveHeld(confirm, name, url) {
  dom.set("[data-glass-settings-name]", element("input", { value: name }));
  dom.set("[data-glass-settings-url]", element("input", { value: url }));
  const answer = Promise.withResolvers();
  host.respond("update_profile_info", () => answer.promise);
  const saving = confirm.fire("click");
  await settle();
  return { saving, answer };
}

test("the URL read for a menu goes to the profile the list shows, also once the list was read again meanwhile", async () => {
  const { data, menu } = profilesPage();
  const read = Promise.withResolvers();
  host.respond("read_profile_text", () => read.promise);
  state.profileContextMenu = { id: "work", x: 0, y: 0 };
  const resolving = data.resolveProfileSource("work");
  host.respond("profiles_snapshot", LIST);
  await data.loadProfilesSnapshot();
  assert.match(settingsItem(menu), /disabled title="Reading this profile…"/u);
  read.resolve({ id: "work", source_url: OLD });
  assert.equal(await resolving, OLD);
  assert.equal(work().sourceUrl, OLD);
  assert.doesNotMatch(settingsItem(menu), /disabled/u, "Settings is offered once the URL is read");
});

test("a menu opened while Settings saves a change offers Settings again only once the saved URL is read", async () => {
  const { data, menu, dialogs, confirm } = profilesPage();
  host.respond("read_profile_text", { id: "work", source_url: OLD });
  assert.equal(await data.resolveProfileSource("work"), OLD);
  state.glassDialog = { kind: "settings", id: "work" };
  host.respond("profiles_snapshot", LIST);
  const { saving, answer } = await saveHeld(confirm, "Office", NEW);
  // The dialog is dismissed, and the menu opened again, before the change is saved.
  state.glassDialog = null;
  state.profileContextMenu = { id: "work", x: 0, y: 0 };
  assert.match(settingsItem(menu), /disabled title="Reading this profile…"/u, "the URL read before is not offered");
  host.respond("read_profile_text", { id: "work", source_url: NEW });
  const reading = data.resolveProfileSource("work");
  await settle();
  assert.equal(host.argsOf("read_profile_text").length, 1, "the read waits for the change");
  answer.resolve(null);
  await saving;
  assert.equal(await reading, NEW);
  assert.equal(host.argsOf("read_profile_text").length, 2);
  assert.doesNotMatch(settingsItem(menu), /disabled/u);
  assert.match(drawn(dialogs, { kind: "settings", id: "work" }).url, /value="https:\/\/example\.test\/new"/u);
});

test("a refused change puts back the URL read before, and a read asked for while it ran reads nothing", async () => {
  const { data, menu, confirm } = profilesPage();
  host.respond("read_profile_text", { id: "work", source_url: OLD });
  await data.resolveProfileSource("work");
  state.glassDialog = { kind: "settings", id: "work" };
  const { saving, answer } = await saveHeld(confirm, "Office", "not a URL");
  state.profileContextMenu = { id: "work", x: 0, y: 0 };
  assert.match(settingsItem(menu), /disabled title="Reading this profile…"/u);
  const reading = data.resolveProfileSource("work");
  answer.resolve(new Error("invalid URL"));
  await saving;
  assert.equal(state.logs[0].message, "Settings failed: invalid URL");
  assert.equal(await reading, OLD);
  assert.equal(host.argsOf("read_profile_text").length, 1, "the URL read before holds");
  assert.doesNotMatch(settingsItem(menu), /disabled/u);
});

test("a read that began before a change was saved is made again after it", async () => {
  const { data, confirm } = profilesPage();
  const early = Promise.withResolvers();
  host.respond("read_profile_text", () => early.promise);
  const reading = data.resolveProfileSource("work");
  await settle();
  state.glassDialog = { kind: "settings", id: "work" };
  host.respond("profiles_snapshot", LIST);
  const { saving, answer } = await saveHeld(confirm, "Office", NEW);
  answer.resolve(null);
  await saving;
  host.respond("read_profile_text", { id: "work", source_url: NEW });
  early.resolve({ id: "work", source_url: OLD });
  assert.equal(await reading, NEW, "the answer for the URL before the change is not kept");
  assert.equal(work().sourceUrl, NEW);
  assert.equal(host.argsOf("read_profile_text").length, 2);
});

test("a settings dialog draws a URL it does not know as no URL to save", () => {
  const { dialogs } = profilesPage();
  const dialog = { kind: "settings", id: "work" };
  let fields = drawn(dialogs, dialog);
  assert.match(fields.url, /value="" placeholder="https:\/\/\.\.\." disabled/u);
  assert.match(fields.markup, /<p class="glass-dialog-copy" role="status">Reading this profile…<\/p>/u);
  assert.match(fields.save, /disabled title="Reading this profile…"/u);
  work().sourceError = "source read failed";
  fields = drawn(dialogs, dialog);
  assert.match(fields.markup, /role="status">Subscription URL could not be read: source read failed<\/p>/u);
  assert.match(fields.save, /disabled title="Subscription URL could not be read: source read failed"/u);
  Object.assign(work(), { sourceUrl: null, sourceError: null });
  fields = drawn(dialogs, dialog);
  assert.doesNotMatch(fields.url, /disabled/u, "a local profile has no URL to lose");
  assert.doesNotMatch(fields.markup, /role="status"/u);
  assert.doesNotMatch(fields.save, /disabled/u);
  work().sourceUrl = undefined;
  dialog.url = "https://example.test/typed";
  assert.doesNotMatch(drawn(dialogs, dialog).save, /disabled/u, "a URL typed in the dialog is known");
});

test("a dialog that saves its change draws what it saves until the change ends", async () => {
  const { data, dialogs, confirm } = profilesPage();
  host.respond("read_profile_text", { id: "work", source_url: OLD });
  await data.resolveProfileSource("work");
  const dialog = { kind: "settings", id: "work" };
  state.glassDialog = dialog;
  host.respond("profiles_snapshot", LIST);
  // Only the name was changed; the URL field holds the URL read before.
  const { saving, answer } = await saveHeld(confirm, " Office ", OLD);
  const fields = drawn(dialogs, dialog);
  assert.match(fields.url, /value="https:\/\/example\.test\/old"/u);
  assert.doesNotMatch(fields.save, /disabled/u);
  answer.resolve(null);
  await saving;
  assert.equal(state.logs[0].message, "Profile settings saved: Office");
});

test("a refused change puts nothing back while a later change of the URL runs", async () => {
  const { data, menu, confirm } = profilesPage();
  host.respond("read_profile_text", { id: "work", source_url: OLD });
  await data.resolveProfileSource("work");
  state.glassDialog = { kind: "settings", id: "work" };
  const first = await saveHeld(confirm, "Office", NEW);
  // Save is pressed again before the first change has ended.
  const second = await saveHeld(confirm, "Office", NEW);
  first.answer.resolve(new Error("profile repository is busy"));
  await first.saving;
  state.profileContextMenu = { id: "work", x: 0, y: 0 };
  assert.match(settingsItem(menu), /disabled title="Reading this profile…"/u, "the URL read before is not offered while the second change runs");
  host.respond("profiles_snapshot", LIST);
  second.answer.resolve(null);
  await second.saving;
  host.respond("read_profile_text", { id: "work", source_url: NEW });
  assert.equal(await data.resolveProfileSource("work"), NEW);
  assert.equal(host.argsOf("read_profile_text").length, 2);
});

test("a read waits for a change of the URL still being saved after a later change was refused", async () => {
  const { data, menu, dialogs, confirm } = profilesPage();
  host.respond("read_profile_text", { id: "work", source_url: OLD });
  await data.resolveProfileSource("work");
  state.glassDialog = { kind: "settings", id: "work" };
  const first = await saveHeld(confirm, "Office", NEW);
  // Save is pressed again, and the host refuses the second change at once.
  const second = await saveHeld(confirm, "Office", NEW);
  second.answer.resolve(new Error("another change of this profile is running"));
  await second.saving;
  state.profileContextMenu = { id: "work", x: 0, y: 0 };
  assert.match(settingsItem(menu), /disabled title="Reading this profile…"/u, "the URL read before is not offered");
  const reading = data.resolveProfileSource("work");
  await settle();
  assert.equal(host.argsOf("read_profile_text").length, 1, "the read waits for the first change");
  host.respond("profiles_snapshot", LIST);
  host.respond("read_profile_text", { id: "work", source_url: NEW });
  first.answer.resolve(null);
  await first.saving;
  assert.equal(await reading, NEW);
  assert.doesNotMatch(settingsItem(menu), /disabled/u);
  assert.match(drawn(dialogs, { kind: "settings", id: "work" }).url, /value="https:\/\/example\.test\/new"/u);
});
