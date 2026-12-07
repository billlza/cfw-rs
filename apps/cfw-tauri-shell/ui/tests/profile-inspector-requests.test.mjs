// The inspector opens for the profile asked for last. One asked for earlier,
// whose reads end later, opens nothing, also when the later one fails. A save
// or an update pressed in the inspector shows what it stored only in that
// inspector, while it is open: one closed since stays closed, and one opened
// since keeps its place and what is typed in it. What is typed in the editor
// while a save runs stays in it; an update replaces it.
import { dom, element, host, spy } from "./support/fake-host.mjs";
import { outcome } from "./support/outcome.mjs";
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { state } from "../src/state.js";
import { createProfileActions } from "../src/profile-actions.js";
import { createProfileMenu } from "../src/profile-menu.js";

const messages = () => state.logs.map((entry) => entry.message);
const stored = (id, digest, body = "{}") => ({ id, name: id === "work" ? "Work" : "Home", body, digest });

/// What became of `press`: "ended", or "still waiting" where it waits for an
/// answer no one gives.
const ended = async (press) => ((await outcome(press)) === "still waiting" ? "still waiting" : "ended");

/// The reads of `command`, held by profile until the test answers them.
function holdReads(command) {
  const waiting = [];
  host.respond(command, ({ id }) => {
    const { promise, resolve, reject } = Promise.withResolvers();
    waiting.push({ id, resolve, reject });
    return promise;
  });
  return {
    asked: () => waiting.map(({ id }) => id),
    answer(id, value) {
      const index = waiting.findIndex((read) => read.id === id);
      assert.notEqual(index, -1, `a read of ${id} waits`);
      const [read] = waiting.splice(index, 1);
      if (value instanceof Error) read.reject(value);
      else read.resolve(value);
    },
  };
}

/// A host change held until the test answers it, as `{ change, answer }`.
function heldChange() {
  const { promise, resolve } = Promise.withResolvers();
  return { change: spy(() => promise), answer: resolve };
}

beforeEach(() => {
  host.reset();
  dom.reset();
  state.profiles = [
    { id: "work", name: "Work", active: false, sourceKind: "subscription", updated: "now" },
    { id: "home", name: "Home", active: true, sourceKind: "local", updated: "now" },
  ];
  state.invalidProfiles = [];
  state.profileInspector = null;
  state.glassDialog = null;
  state.profileContextMenu = null;
  state.logs = [];
});

function actionDeps(overrides = {}) {
  return {
    renderPage: spy(),
    renderGlassOverlays: spy(),
    scheduleRender: spy(),
    runProfileMenuAction: spy(async () => undefined),
    invokeProfileChange: spy(async (command, args) => ({ id: args.id, name: "Work", bytes: 2 })),
    loadProfilesSnapshot: spy(async () => true),
    selectProfileById: spy(async () => true),
    openCredentialSetup: spy(async () => undefined),
    resolveProfileSource: spy(async () => null),
    openProfileContextMenu: spy(),
    showInvalidProfileSource: spy(async () => undefined),
    ...overrides,
  };
}

/// The page bound with an edit button for each of `ids`, and the editor of
/// the inspector open, drawn as the page draws it: with the stored profile.
function bindPage(d, ids = ["work", "home"]) {
  const buttons = ids.map((id) => element("button", { dataset: { profileAction: "edit", profileId: id } }));
  dom.setAll("[data-profile-action]", buttons);
  const open = state.profileInspector?.mode === "edit" ? state.profileInspector : null;
  const editor = dom.set("[data-profile-editor]", open ? element("textarea", { value: open.profile?.body ?? "" }) : null);
  const page = createProfileActions(d);
  page.bindPage();
  return { ...page, buttons: Object.fromEntries(ids.map((id, index) => [id, buttons[index]])), editor };
}

async function type(field, text) {
  field.value = text;
  await field.fire("input");
}

/// The editor of profile `id` open in the inspector, as an edit button opens it.
async function openEditor(d, id) {
  host.respond("read_profile_text", ({ id: read }) => stored(read, "d1"));
  const page = bindPage(d);
  await page.buttons[id].fire("click");
  assert.equal(state.profileInspector?.profile.id, id, `the editor of ${id} is open`);
  return bindPage(d);
}

test("an inspector asked for earlier opens nothing as its read ends after a later one's", async () => {
  const reads = holdReads("read_profile_text");
  const d = actionDeps();
  const { buttons } = bindPage(d);
  const first = buttons.work.fire("click");
  const second = buttons.home.fire("click");
  assert.deepEqual(reads.asked(), ["work", "home"]);
  reads.answer("home", stored("home", "h"));
  assert.equal(await ended(second), "ended");
  reads.answer("work", stored("work", "w"));
  assert.equal(await ended(first), "ended");
  assert.equal(state.profileInspector.profile.id, "home", "the inspector asked for last stays");
  assert.deepEqual(messages(), ["edit opened for home"], "nothing is said to open that did not");
});

test("an inspector asked for earlier opens nothing when a later one fails", async () => {
  const reads = holdReads("read_profile_text");
  const d = actionDeps();
  const { buttons } = bindPage(d);
  const first = buttons.work.fire("click");
  const second = buttons.home.fire("click");
  reads.answer("home", new Error("gone"));
  assert.equal(await ended(second), "ended");
  reads.answer("work", stored("work", "w"));
  assert.equal(await ended(first), "ended");
  assert.equal(state.profileInspector, null);
  assert.deepEqual(messages(), ["edit failed for home: gone"]);
});

test("a menu item's inspector asked for before a button's opens nothing as its read ends last", async () => {
  const reads = holdReads("read_profile_text");
  const d = actionDeps();
  const menu = createProfileMenu({ ...d, resolveProfileSource: spy(async () => null) });
  const { buttons } = bindPage(d);
  const fromMenu = menu.runProfileMenuAction("outbounds", "work");
  const fromButton = buttons.home.fire("click");
  reads.answer("home", stored("home", "h"));
  assert.equal(await ended(fromButton), "ended");
  reads.answer("work", stored("work", "w"));
  assert.equal(await ended(fromMenu), "ended");
  assert.equal(state.profileInspector.profile.id, "home");
  assert.deepEqual(messages(), ["edit opened for home"]);
});

test("reopening the same editor reuses its draft and supersedes another pending open", async () => {
  const d = actionDeps();
  const { buttons, editor } = await openEditor(d, "work");
  const original = state.profileInspector;
  await type(editor, '{"route":{}}');
  const reads = holdReads("read_profile_text");
  const pending = buttons.home.fire("click");
  await type(editor, '{"route":{"final":"direct"}}');
  await buttons.work.fire("click");
  assert.deepEqual(reads.asked(), ["home"]);
  reads.answer("home", stored("home", "h"));
  await pending;
  assert.equal(state.profileInspector, original);
  assert.equal(bindPage(d).editor.value, '{"route":{"final":"direct"}}');
});

test("closing the editor also cancels a pending request to open another", async () => {
  const { actions, buttons } = await openEditor(actionDeps(), "work");
  const reads = holdReads("read_profile_text");
  const pending = buttons.home.fire("click");
  await actions["close-profile-inspector"]();
  reads.answer("home", stored("home", "h"));
  await pending;
  assert.equal(state.profileInspector, null);
});

test("a save that ends after its inspector was closed leaves it closed", async () => {
  const { change, answer } = heldChange();
  const d = actionDeps({ invokeProfileChange: change });
  const { actions, editor } = await openEditor(d, "work");
  await type(editor, "{\"route\":{}}");
  const saving = actions["save-profile-editor"]();
  assert.equal(change.count(), 1);
  await actions["close-profile-inspector"]();
  const reads = host.argsOf("read_profile_text").length;
  answer({ id: "work", name: "Work", bytes: 2 });
  assert.equal(await ended(saving), "ended");
  assert.equal(state.profileInspector, null);
  assert.equal(host.argsOf("read_profile_text").length, reads, "nothing is read for an inspector that is closed");
  assert.deepEqual(d.openCredentialSetup.calls, [["work"]], "the saved profile still has its credentials checked");
});

test("a save that ends after another inspector opened leaves that one and what is typed in it", async () => {
  const { change, answer } = heldChange();
  const d = actionDeps({ invokeProfileChange: change });
  const { actions, editor } = await openEditor(d, "work");
  await type(editor, "{\"route\":{}}");
  const saving = actions["save-profile-editor"]();
  const page = bindPage(d);
  await page.buttons.home.fire("click");
  const home = state.profileInspector;
  await type(bindPage(d).editor, "{\"log\":{}}");
  answer({ id: "work", name: "Work", bytes: 2 });
  assert.equal(await ended(saving), "ended");
  assert.equal(state.profileInspector, home);
  assert.equal(home.profile.id, "home");
  assert.equal(home.draft, "{\"log\":{}}");
});

test("what is typed while a save runs stays in the editor, over the profile as it was saved", async () => {
  const { change, answer } = heldChange();
  const d = actionDeps({ invokeProfileChange: change });
  const { actions, editor } = await openEditor(d, "work");
  const inspector = state.profileInspector;
  await type(editor, "{\"route\":{}}");
  const saving = actions["save-profile-editor"]();
  await type(editor, "{\"route\":{\"final\":\"direct\"}}");
  host.respond("read_profile_text", ({ id }) => stored(id, "d2", "{\"route\":{}}"));
  answer({ id: "work", name: "Work", bytes: 2, digest: "d2" });
  assert.equal(await ended(saving), "ended");
  assert.equal(state.profileInspector, inspector, "the inspector it was pressed in shows the saved profile");
  assert.equal(inspector.profile.digest, "d2");
  assert.equal(inspector.draft, "{\"route\":{\"final\":\"direct\"}}");
  assert.equal(bindPage(d).editor.value, "{\"route\":{\"final\":\"direct\"}}");
});

// The profile can change between the save and its readback, as an automatic
// update replaces it. What was typed meanwhile was typed over what the save
// stored, so its next save is checked against that and refused, never
// written over the change that came after.
test("what is typed while a save runs is saved against that save, not a change after it", async () => {
  const { change, answer } = heldChange();
  const d = actionDeps({ invokeProfileChange: change });
  const { actions, editor } = await openEditor(d, "work");
  const inspector = state.profileInspector;
  await type(editor, "{\"route\":{}}");
  const saving = actions["save-profile-editor"]();
  await type(editor, "{\"route\":{\"final\":\"direct\"}}");
  host.respond("read_profile_text", ({ id }) => stored(id, "d3", "{\"outbounds\":[]}"));
  answer({ id: "work", name: "Work", bytes: 2, digest: "d2" });
  assert.equal(await ended(saving), "ended");
  assert.equal(inspector.draft, "{\"route\":{\"final\":\"direct\"}}", "what was typed stays");
  assert.equal(inspector.profile.digest, "d2", "on the profile as the save stored it");
  assert.equal(bindPage(d).editor.value, "{\"route\":{\"final\":\"direct\"}}");
  await actions["save-profile-editor"]();
  assert.deepEqual(change.calls[1], ["save_profile_text", { id: "work", expectedDigest: "d2", body: "{\"route\":{\"final\":\"direct\"}}" }]);
});

test("an update shows what it stored only in the inspector it was pressed in, while that one is open", async () => {
  const { change, answer } = heldChange();
  const d = actionDeps({ runProfileMenuAction: change });
  const { actions } = await openEditor(d, "work");
  const updating = actions["update-profile-from-inspector"]();
  assert.deepEqual(change.calls, [["update", "work"]]);
  await actions["close-profile-inspector"]();
  answer();
  assert.equal(await ended(updating), "ended");
  assert.equal(state.profileInspector, null, "an inspector closed since stays closed");

  const next = heldChange();
  const later = actionDeps({ runProfileMenuAction: next.change });
  const reopened = await openEditor(later, "work");
  const again = reopened.actions["update-profile-from-inspector"]();
  await bindPage(later).buttons.home.fire("click");
  const home = state.profileInspector;
  next.answer();
  assert.equal(await ended(again), "ended");
  assert.equal(state.profileInspector, home, "an inspector opened since keeps its place");
  assert.equal(home.profile.id, "home");
});

// As before: what was typed while the update ran was typed over the profile
// that it replaced.
test("an update replaces what was typed in the editor, also while it ran", async () => {
  const { change, answer } = heldChange();
  const d = actionDeps({ runProfileMenuAction: change });
  const { actions, editor } = await openEditor(d, "work");
  await type(editor, "{\"route\":{}}");
  const updating = actions["update-profile-from-inspector"]();
  await type(editor, "{\"route\":{\"final\":\"direct\"}}");
  host.respond("read_profile_text", ({ id }) => stored(id, "d2", "{\"outbounds\":[]}"));
  answer();
  assert.equal(await ended(updating), "ended");
  assert.equal(state.profileInspector.profile.digest, "d2");
  assert.equal(state.profileInspector.draft, undefined);
  assert.equal(bindPage(d).editor.value, "{\"outbounds\":[]}", "the editor is drawn with the updated profile");
});
