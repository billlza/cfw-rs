// A dialog whose action succeeds closes as that action ends, while it is the
// dialog open, and nothing else closes with it. The user may have dismissed
// it while the action ran and opened another, a DNS query with what they
// typed there, the network settings form or the menu of a profile: the
// success leaves that one open, as it is. These are
// the copy of a profile, its name and URL, the credentials it is missing, the
// cleanup of unused credentials, the migration of a legacy profile and the
// opening of the download page of an update; a deletion and a reset of the
// preferences close theirs the same way. support/render-harness.mjs drives
// the real overlays, so their closing is the one the app does.
import assert from "node:assert/strict";
import test from "node:test";
import {
  OVERLAY_SLOTS, PROFILE_ID, appModule, deferred, dispatchDocumentEvent, interactiveElement, invocationDetails,
  querySelectorAllElements, querySelectorElements, renderPage, responses, state, waitForInvocation,
} from "./support/render-harness.mjs";

const REFERENCE = Object.freeze({ id: "5d1f4e9c-1c1a-4a2b-8f3d-2b6f9c0a7e11", kind: "trojan_password" });
const PREVIEW = "8f14e45f-ceea-4670-a91e-2f0f1d5e6a7b";
const LEGACY = Object.freeze({
  status: "ready", preview_id: PREVIEW, name: "iKuuu", source_host: "subscription.example", legacy_bytes: 2048, active: true,
});
const RELEASE = Object.freeze({
  available: true, current: "0.4.0", version: "0.4.1", notes: null, date: null,
  install: { supported: false, code: "unsupported_installation" },
});

/// A button or field of a dialog, as the overlay layer binds it.
function control(dataset = {}, value = "") {
  const node = interactiveElement();
  Object.assign(node.dataset, dataset);
  node.value = value;
  return node;
}

// Each dialog: how it opens as the user opens it, the button that confirms
// its action, the command whose answer ends that action, what the host
// answers when it succeeds, and the line the success logs.
const DIALOGS = [
  {
    name: "the copy of a profile",
    async open() {
      querySelectorElements.set("[data-glass-copy-name]", control({}, "Work copy"));
      state.glassDialog = { kind: "copy", id: PROFILE_ID };
      return { selector: "[data-glass-copy-confirm]", dataset: { glassCopyConfirm: PROFILE_ID } };
    },
    command: "import_profile_text",
    answer: { id: "c3d0a0c4-6f0e-4a59-9a43-8d0b1b0f6a51", name: "Work copy", bytes: 2 },
    success: "Copied profile to Work copy; select it to make it active",
  },
  {
    name: "the name and URL of a profile",
    async open() {
      querySelectorElements.set("[data-glass-settings-name]", control({}, "Office"));
      querySelectorElements.set("[data-glass-settings-url]", control({}, ""));
      state.glassDialog = { kind: "settings", id: PROFILE_ID };
      return { selector: "[data-glass-settings-confirm]", dataset: { glassSettingsConfirm: PROFILE_ID } };
    },
    command: "update_profile_info",
    answer: null,
    success: "Profile settings saved: Office",
  },
  {
    name: "the credentials a profile is missing",
    async open() {
      const secret = control({ credentialIndex: "0" });
      querySelectorAllElements.set("[data-credential-secret]", [secret]);
      state.credentialSetup = {
        profileId: PROFILE_ID, profileName: "Work", requiredCount: 1, presentCount: 0, missing: [REFERENCE],
        vaultAvailable: true, error: null,
      };
      state.glassDialog = { kind: "credentials", id: PROFILE_ID };
      return {
        selector: "[data-glass-credentials-confirm]", dataset: { glassCredentialsConfirm: PROFILE_ID },
        async typed() { secret.value = "hunter2"; await secret.trigger("input"); },
      };
    },
    command: "provision_profile_credentials",
    answer: { profile_id: PROFILE_ID },
    success: "Stored 1 credential reference(s) for Work",
  },
  {
    name: "the cleanup of unused credentials",
    async open() {
      state.credentialGcPreview = { previewId: PREVIEW, orphanCount: 1, orphanReferences: [REFERENCE] };
      state.glassDialog = { kind: "credential-cleanup" };
      return { selector: "[data-glass-credential-gc-confirm]", dataset: {} };
    },
    command: "commit_credential_gc",
    answer: { removed_count: 1 },
    success: "Removed 1 unused credential reference(s)",
  },
  {
    name: "the migration of a legacy profile",
    async open() {
      responses.apply_active_profile = { name: "iKuuu", applied: false, bytes: 2048 };
      state.legacyProfileMigrationPreview = LEGACY;
      state.glassDialog = { kind: "legacy-profile-migration", payload: LEGACY, busy: false, error: null };
      return { selector: "[data-glass-legacy-migration-confirm]", dataset: { previewId: PREVIEW } };
    },
    command: "commit_legacy_cfw_profile_migration",
    answer: {
      id: "bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb", name: "iKuuu", bytes: 2048, digest: "c".repeat(64),
      reused: false, selected: true,
    },
    success: "iKuuu imported, credentials verified, and selected",
  },
  {
    name: "the opening of the download page of an update",
    async open(confirm) {
      responses.check_for_updates = RELEASE;
      querySelectorAllElements.set("[data-glass-open-update]", [confirm]);
      await appModule.handleAction("check-for-updates");
      return { selector: "[data-glass-open-update]", dataset: {} };
    },
    command: "open_available_update",
    answer: { opened: true, installed: false, version: "0.4.1" },
    success: "Official v0.4.1 download page opened",
  },
];

const made = (command) => invocationDetails.filter((entry) => entry.command === command).length;

/// What became of `press`: "ended", or "still waiting" where it waits for good.
async function ending(press) {
  let timer;
  const waited = new Promise((resolve) => { timer = setTimeout(resolve, 2000, "still waiting"); });
  try {
    return await Promise.race([press.then(() => "ended"), waited]);
  } finally {
    clearTimeout(timer);
  }
}

/// The DNS query, opened as its button opens it, with `typed` typed as the name.
async function openQuery(typed) {
  const name = control();
  querySelectorAllElements.set("[data-glass-dns-name]", [name]);
  await appModule.handleAction("dns-query");
  name.value = typed;
  await name.trigger("input");
  return state.glassDialog;
}

/// What the user opens while the action runs, as its button opens it.
const OPENED_SINCE = {
  query: () => openQuery("typed.example"),
  form: async () => {
    await appModule.handleAction("open-runtime-settings");
    return state.runtimeSettingsDialog;
  },
  menu: async () => {
    const card = control({ profileCard: PROFILE_ID });
    querySelectorAllElements.set("[data-profile-card]", [card]);
    await renderPage("profiles");
    await card.trigger("contextmenu", { clientX: 40, clientY: 40 });
    return state.profileContextMenu;
  },
};

/// What is open: its own dialog, what was opened since, another dialog by its
/// kind, or nothing.
function shown(own, since) {
  const open = [];
  const dialog = state.glassDialog;
  if (dialog) open.push(dialog === own ? "its own dialog" : dialog === since ? `the DNS query (${dialog.payload.name})` : dialog.kind);
  const form = state.runtimeSettingsDialog;
  if (form) open.push(form === since ? "the network settings form" : "another network settings form");
  const menu = state.profileContextMenu;
  if (menu) open.push(menu === since ? "the menu of the profile" : "another menu");
  return open;
}

test("a dialog whose action succeeds closes itself, and leaves open a dialog the user opened while it ran", async () => {
  const original = {
    overlays: OVERLAY_SLOTS.map((slot) => state[slot]), page: state.activePage, info: state.updateInfo,
    setup: state.credentialSetup, cleanup: state.credentialGcPreview, legacy: state.legacyProfileMigrationPreview,
    check: responses.check_for_updates,
  };
  const found = [];
  responses.read_profile_text = { id: PROFILE_ID, body: "{}", source_url: null };
  try {
    await renderPage("profiles");
    for (const dialog of DIALOGS) {
      for (const then of [null, "query", "form", "menu"]) {
        for (const slot of OVERLAY_SLOTS) state[slot] = null;
        querySelectorAllElements.clear();
        querySelectorElements.clear();
        const confirm = control();
        const opened = await dialog.open(confirm);
        Object.assign(confirm.dataset, opened.dataset);
        querySelectorAllElements.set(opened.selector, [confirm]);
        await renderPage("profiles");
        await opened.typed?.();
        const own = state.glassDialog;
        const answer = deferred();
        responses[dialog.command] = () => answer.promise;
        const before = made(dialog.command);
        const logged = state.logs;
        const pressed = confirm.trigger("click");
        await waitForInvocation(dialog.command, before);
        let since = null;
        if (then) {
          // The user dismisses the dialog while its action runs, and opens
          // another.
          await dispatchDocumentEvent("keydown", { key: "Escape" });
          since = await OPENED_SINCE[then]();
        }
        answer.resolve(dialog.answer);
        const ended = await ending(pressed);
        const succeeded = state.logs.some((entry) => !logged.includes(entry) && entry.message === dialog.success);
        found.push({ dialog: dialog.name, then, ended, succeeded, open: shown(own, since) });
      }
    }
  } finally {
    for (const { command } of DIALOGS) delete responses[command];
    delete responses.read_profile_text;
    delete responses.apply_active_profile;
    responses.check_for_updates = original.check;
    querySelectorAllElements.clear();
    querySelectorElements.clear();
    OVERLAY_SLOTS.forEach((slot, index) => { state[slot] = original.overlays[index]; });
    Object.assign(state, {
      updateInfo: original.info, credentialSetup: original.setup, credentialGcPreview: original.cleanup,
      legacyProfileMigrationPreview: original.legacy,
    });
    await renderPage(original.page);
  }
  assert.deepEqual(found, DIALOGS.flatMap(({ name }) => [
    { dialog: name, then: null, ended: "ended", succeeded: true, open: [] },
    { dialog: name, then: "query", ended: "ended", succeeded: true, open: ["the DNS query (typed.example)"] },
    { dialog: name, then: "form", ended: "ended", succeeded: true, open: ["the network settings form"] },
    { dialog: name, then: "menu", ended: "ended", succeeded: true, open: ["the menu of the profile"] },
  ]));
});
