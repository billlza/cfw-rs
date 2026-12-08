// The credentials of a profile that an import, a save of its editor or a drop
// brought are asked for as it ends, in the dialog that checks the vault for
// them. That dialog opens unless another dialog was asked for since the
// action began, or one is open by then: it would take the place of what the
// user went to. The log then says how to check them. A drop of several
// profiles opens the dialog of one, and that of another only once no dialog
// is open.
import { dom, element, host, spy } from "./support/fake-host.mjs";
import { outcome } from "./support/outcome.mjs";
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { state } from "../src/state.js";
import { askForDialog } from "../src/dialog-requests.js";
import { createHostEvents } from "../src/host-events.js";
import { createProfileActions } from "../src/profile-actions.js";

/// What became of `press`: "ended", or "still waiting" where it waits for an
/// answer no one gives.
const ended = async (press) => ((await outcome(press)) === "still waiting" ? "still waiting" : "ended");
const warnings = () => state.logs.filter((entry) => entry.level === "warning").map((entry) => entry.message);
const notChecked = (name) => new RegExp(`credentials of ${name} were not checked`, "u");

/// The imports and saves the page asks of the host, each held until the test
/// answers it, in the order they were asked for.
function heldChanges() {
  const waiting = [];
  const change = spy(() => {
    const { promise, resolve } = Promise.withResolvers();
    waiting.push(resolve);
    return promise;
  });
  const answer = (result) => {
    assert.ok(waiting.length > 0, "a change waits for its answer");
    waiting.shift()({ bytes: 2, digest: "d", ...result });
  };
  return { change, answer };
}

beforeEach(() => {
  host.reset();
  dom.reset();
  state.profiles = [
    { id: "work", name: "Work", active: false, sourceKind: "subscription", updated: "now" },
    { id: "home", name: "Home", active: true, sourceKind: "local", updated: "now" },
  ];
  state.invalidProfiles = [];
  state.activePage = "profiles";
  state.profileInspector = null;
  state.glassDialog = null;
  state.profileContextMenu = null;
  state.runtimeSettingsDialog = null;
  state.automationDialog = null;
  state.credentialSetup = null;
  state.dialogRequests = 0;
  state.connections = [];
  state.connectionDetailId = null;
  state.connectionPanel = "live";
  state.logs = [];
});

/// The page around the profile actions. The credentials open as the dialog
/// of the page does: it is then the dialog that is open.
function pageDeps(change) {
  return {
    renderPage: spy(),
    renderGlassOverlays: spy(),
    scheduleRender: spy(),
    runProfileMenuAction: spy(async () => undefined),
    invokeProfileChange: change,
    loadProfilesSnapshot: spy(async () => true),
    selectProfileById: spy(async () => true),
    reserveProfileSelection: () => async () => true,
    openCredentialSetup: spy(async (id) => { state.glassDialog = { kind: "credentials", id }; }),
    resolveProfileSource: spy(async () => null),
    openProfileContextMenu: spy(),
    showInvalidProfileSource: spy(async () => undefined),
  };
}

/// The profile actions with the import box bound and `link` typed in it.
async function withLink(d, link) {
  const page = createProfileActions(d);
  const box = dom.set("[data-profile-url]", element("textarea"));
  page.bindPage();
  box.value = link;
  await box.fire("input");
  return page;
}

/// The events of the host, as the page reacts to them with `page`'s profile
/// actions.
function hostEvents(page) {
  return createHostEvents({ renderPage: spy(), scheduleRender: spy(), ...page });
}

test("an import opens the credentials of what it imported as it ends, when no dialog was asked for or opened meanwhile", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const page = await withLink(d, "socks5://127.0.0.1:1080");
  const importing = page.actions["import-profile"]();
  answer({ id: "new", name: "New" });
  assert.equal(await ended(importing), "ended");
  assert.deepEqual(d.openCredentialSetup.calls, [["new"]]);
  assert.deepEqual(warnings(), []);
});

test("an import that ends while a dialog opened meanwhile is open leaves that dialog, and the log says how to check the credentials", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const page = await withLink(d, "socks5://127.0.0.1:1080");
  const importing = page.actions["import-profile"]();
  assert.equal(change.count(), 1);
  // The DNS query opens at once, as it is asked for.
  const query = { kind: "dns-query", payload: { name: "example.test", type: "A", result: null } };
  state.glassDialog = query;
  answer({ id: "new", name: "New" });
  assert.equal(await ended(importing), "ended");
  assert.equal(d.openCredentialSetup.count(), 0, "nothing opens over the query");
  assert.equal(state.glassDialog, query);
  assert.match(warnings().join("\n"), notChecked("New"));
});

test("an import that ends while a dialog asked for meanwhile reads lets that one open", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const page = await withLink(d, "https://example.test/sub");
  const importing = page.actions["import-profile"]();
  assert.equal(change.count(), 1);
  // The network form is asked for at its press and opens as its read ends.
  const form = askForDialog(state);
  answer({ id: "new", name: "New" });
  assert.equal(await ended(importing), "ended");
  assert.equal(d.openCredentialSetup.count(), 0);
  assert.ok(form(), "the form asked for during the import opens as its read ends");
  assert.match(warnings().join("\n"), notChecked("New"));
});

test("a file import that ends while a dialog asked for meanwhile reads lets that one open", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const page = createProfileActions(d);
  const file = { name: "home.json", size: 2, arrayBuffer: async () => new TextEncoder().encode("{}").buffer };
  dom.set("[data-profile-file]", element("input", { files: [file], value: "home.json" }));
  const importing = page.actions["import-profile-file"]();
  assert.equal(await ended(importing), "still waiting");
  assert.equal(change.count(), 1, "the file was read and its import asked for");
  const form = askForDialog(state);
  answer({ id: "new", name: "New" });
  assert.equal(await ended(importing), "ended");
  assert.equal(d.openCredentialSetup.count(), 0);
  assert.ok(form(), "the form asked for during the import opens as its read ends");
  assert.match(warnings().join("\n"), notChecked("New"));
});

test("a save of the editor that ends while a dialog asked for meanwhile reads lets that one open", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  host.respond("read_profile_text", ({ id }) => ({ id, name: "Work", body: "{}", digest: "w2" }));
  state.profileInspector = { mode: "edit", id: "work", profile: { id: "work", name: "Work", body: "{}", digest: "w1" } };
  const page = createProfileActions(d);
  const saving = page.actions["save-profile-editor"]();
  assert.equal(change.count(), 1);
  const form = askForDialog(state);
  answer({ id: "work", name: "Work" });
  assert.equal(await ended(saving), "ended");
  assert.equal(d.openCredentialSetup.count(), 0);
  assert.ok(form(), "the form asked for during the save opens as its read ends");
  assert.match(warnings().join("\n"), notChecked("Work"));
});

test("the credentials an import opens are asked for, so a dialog asked for before the import opens nothing as its read ends", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const page = await withLink(d, "socks5://127.0.0.1:1080");
  const form = askForDialog(state);
  const importing = page.actions["import-profile"]();
  answer({ id: "new", name: "New" });
  assert.equal(await ended(importing), "ended");
  assert.deepEqual(d.openCredentialSetup.calls, [["new"]]);
  // The user closes the credentials before the read of the form ends.
  state.glassDialog = null;
  assert.equal(form(), false, "the form was asked for before the credentials");
});

test("a profile dropped while a form is open opens no credentials over it", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const form = { kind: "network" };
  state.runtimeSettingsDialog = form;
  const dropping = hostEvents(createProfileActions(d)).onDragDrop({ payload: { paths: ["/drops/home.json"] } });
  answer({ id: "new", name: "New" });
  assert.equal(await ended(dropping), "ended");
  assert.equal(d.openCredentialSetup.count(), 0);
  assert.equal(state.glassDialog, null, "the form keeps its place");
  assert.equal(state.runtimeSettingsDialog, form);
  assert.match(warnings().join("\n"), notChecked("New"));
});

test("a profile dropped while Connections shows the info of a connection opens no credentials over it", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  state.activePage = "connections";
  state.connections = [{ id: "c1" }];
  state.connectionDetailId = "c1";
  const dropping = hostEvents(createProfileActions(d)).onDragDrop({ payload: { paths: ["/drops/home.json"] } });
  answer({ id: "new", name: "New" });
  assert.equal(await ended(dropping), "ended");
  assert.equal(d.openCredentialSetup.count(), 0);
  assert.match(warnings().join("\n"), notChecked("New"));
});

test("a drop of two profiles opens the credentials of the first and leaves them open as the second is imported", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const dropping = hostEvents(createProfileActions(d)).onDragDrop({ payload: { paths: ["/drops/a.json", "/drops/b.json"] } });
  answer({ id: "a", name: "A" });
  assert.equal(await ended(dropping), "still waiting");
  assert.equal(change.count(), 2, "the second import is asked for once the first ended");
  assert.deepEqual(d.openCredentialSetup.calls, [["a"]]);
  answer({ id: "b", name: "B" });
  assert.equal(await ended(dropping), "ended");
  assert.deepEqual(d.openCredentialSetup.calls, [["a"]], "the credentials of the second do not replace those of the first");
  assert.deepEqual(state.glassDialog, { kind: "credentials", id: "a" });
  assert.match(warnings().join("\n"), notChecked("B"));
});

test("a drop of two profiles opens the credentials of the second once those of the first were closed", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const dropping = hostEvents(createProfileActions(d)).onDragDrop({ payload: { paths: ["/drops/a.json", "/drops/b.json"] } });
  answer({ id: "a", name: "A" });
  assert.equal(await ended(dropping), "still waiting");
  state.glassDialog = null;
  answer({ id: "b", name: "B" });
  assert.equal(await ended(dropping), "ended");
  assert.deepEqual(d.openCredentialSetup.calls, [["a"], ["b"]]);
  assert.deepEqual(warnings(), []);
});

test("a drop during which a dialog was asked for opens none of its credentials, also where no dialog is open as an import ends", async () => {
  const { change, answer } = heldChanges();
  const d = pageDeps(change);
  const dropping = hostEvents(createProfileActions(d)).onDragDrop({ payload: { paths: ["/drops/a.json", "/drops/b.json"] } });
  assert.equal(change.count(), 1);
  const form = askForDialog(state);
  answer({ id: "a", name: "A" });
  assert.equal(await ended(dropping), "still waiting");
  assert.equal(d.openCredentialSetup.count(), 0);
  assert.ok(form(), "the form asked for during the drop opens as its read ends");
  answer({ id: "b", name: "B" });
  assert.equal(await ended(dropping), "ended");
  assert.equal(d.openCredentialSetup.count(), 0, "the drop was asked for before the form");
  assert.match(warnings().join("\n"), notChecked("A"));
  assert.match(warnings().join("\n"), notChecked("B"));
});
