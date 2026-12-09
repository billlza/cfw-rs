// What is typed on Profiles stays as the page draws itself again: a link in
// the import box and the edits in the editor of a profile. The page is drawn
// again at each change of the engine, after an import or a save is refused,
// and after Paste URL. The editor goes to the section it was opened at once,
// as it opens. A WebView makes the fields again from the markup at each draw,
// with what the markup puts in them, and so does this file;
// support/render-harness.mjs keeps one stand-in for each selector.
import assert from "node:assert/strict";
import test, { afterEach } from "node:test";
import {
  PROFILE_ID, appModule, deferred, dispatchDocumentEvent, emit, interactiveElement, invocationDetails, page,
  querySelectorAllElements, querySelectorElements, renderPage, responses, state, waitForInvocation,
} from "./support/render-harness.mjs";

const LINK = "socks://synthetic-user:synthetic-secret@proxy.example.com:29177";
const SUBSCRIPTION = "https://subscription.example/sub?token=synthetic-token";
const BODY = '{\n  "outbounds": [{ "type": "direct", "tag": "direct" }],\n  "route": { "final": "direct" }\n}';
const EDITED = BODY.replace('"final": "direct"', '"final": "direct", "rules": []');
const STORED = Object.freeze({ id: PROFILE_ID, name: "Work", body: BODY, digest: "d".repeat(64), source_url: null });
const IMPORTED = Object.freeze({
  id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", name: "Imported", bytes: 400, active: false, updated_epoch_secs: 1,
  source_kind: "subscription",
});

// The textareas of the page, by their selector and the markup that draws them.
const FIELDS = new Map([
  ["[data-profile-url]", /<textarea data-profile-url[^>]*>([^<]*)<\/textarea>/u],
  ["[data-profile-editor]", /<textarea class="profile-editor" data-profile-editor[^>]*>([^<]*)<\/textarea>/u],
]);
const drawn = new Map([...FIELDS.keys()].map((selector) => [selector, []]));
let markup = "";

/// A textarea's text as the HTML parser reads it: a first newline dropped and
/// the character references decoded.
function parsed(text) {
  return text.replace(/^\n/u, "").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"')
    .replaceAll("&#039;", "'").replaceAll("&amp;", "&");
}

Object.defineProperty(page, "innerHTML", {
  configurable: true,
  get: () => markup,
  set(html) {
    markup = html;
    for (const [selector, pattern] of FIELDS) {
      const found = html.match(pattern);
      if (!found) {
        querySelectorElements.delete(selector);
        continue;
      }
      const field = Object.setPrototypeOf(interactiveElement("textarea"), HTMLTextAreaElement.prototype);
      Object.assign(field, {
        value: parsed(found[1]),
        focused: false,
        selection: null,
        focus() { field.focused = true; },
        setSelectionRange(start, end) { field.selection = [start, end]; },
      });
      querySelectorElements.set(selector, field);
      drawn.get(selector).push(field);
    }
  },
});

const box = () => drawn.get("[data-profile-url]").at(-1);
const editor = () => drawn.get("[data-profile-editor]").at(-1);
const made = (command) => invocationDetails.filter((entry) => entry.command === command);
const logged = (text) => state.logs.some(({ message }) => message.includes(text));

async function type(field, text) {
  field.value = text;
  await field.trigger("input");
}

/// The page drawn again, as a change of the engine draws it.
const engineChanged = () => emit("cfw://engine-event", { type: "snapshot_changed" });

/// Presses the button of `action` as the page's delegated click does, which
/// logs a refusal and draws the page again, and waits until `refusal` is
/// logged.
async function press(action, refusal) {
  const prior = globalThis.Element;
  globalThis.Element = class {};
  const button = Object.assign(Object.create(globalThis.Element.prototype), {
    dataset: { action },
    closest: (selector) => (selector === "[data-action]" ? button : null),
  });
  try {
    await dispatchDocumentEvent("click", { target: button });
  } finally {
    if (prior === undefined) delete globalThis.Element;
    else globalThis.Element = prior;
  }
  for (let attempt = 0; attempt < 100 && !logged(refusal); attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.ok(logged(refusal), `${action} is refused with ${refusal}`);
}

/// What became of `action`: "ended", or "still waiting" where it waits for good.
async function ending(action) {
  let timer;
  const waited = new Promise((resolve) => { timer = setTimeout(resolve, 2000, "still waiting"); });
  try {
    return await Promise.race([action.then(() => "ended"), waited]);
  } finally {
    clearTimeout(timer);
  }
}

/// Runs `body` with the host answering `answers`, and puts back what it
/// answered before.
async function answering(answers, body) {
  const before = new Map(Object.keys(answers).map((command) => [
    command, Object.hasOwn(responses, command) ? { value: responses[command] } : null,
  ]));
  Object.assign(responses, answers);
  try {
    await body();
  } finally {
    for (const [command, prior] of before) {
      if (prior) responses[command] = prior.value;
      else delete responses[command];
    }
  }
}

/// Opens the editor of the profile as the ‹› button of its card does.
async function openEditor() {
  const open = interactiveElement();
  Object.assign(open.dataset, { profileAction: "edit", profileId: PROFILE_ID });
  querySelectorAllElements.set("[data-profile-action]", [open]);
  try {
    await renderPage("profiles");
    await open.trigger("click");
  } finally {
    querySelectorAllElements.delete("[data-profile-action]");
  }
  assert.equal(editor().value, BODY, "the editor opens with what is stored");
}

// The user empties the box and closes the editor and any dialog.
afterEach(async () => {
  await renderPage("profiles");
  await type(box(), "");
  Object.assign(state, { profileInspector: null, glassDialog: null, credentialSetup: null });
  await renderPage("profiles");
});

test("a link typed in the import box stays as a change of the engine draws the page again", async () => {
  await renderPage("profiles");
  const typedIn = box();
  await type(typedIn, LINK);
  await engineChanged();
  assert.notEqual(box(), typedIn, "the page drew a new box");
  assert.equal(box().value, LINK);
});

test("Paste URL puts the text of the clipboard in the import box", async () => {
  await renderPage("profiles");
  const read = navigator.clipboard.readText;
  navigator.clipboard.readText = async () => ` ${SUBSCRIPTION} \n`;
  try {
    const pastedInto = box();
    await appModule.handleAction("paste-profile-url");
    assert.notEqual(box(), pastedInto, "the page drew a new box");
    assert.equal(box().value, SUBSCRIPTION);
  } finally {
    navigator.clipboard.readText = read;
  }
});

test("a refused import keeps the link in the box", async () => {
  await answering({ import_profile_text: () => Promise.reject(new Error("synthetic refusal")) }, async () => {
    await renderPage("profiles");
    await type(box(), LINK);
    await press("import-profile", "synthetic refusal");
    assert.equal(made("import_profile_text").at(-1).args.body, LINK);
    assert.equal(box().value, LINK);
  });
});

test("an import lets go of the link it imported, and keeps a link typed while it ran", async () => {
  const listed = responses.profiles_snapshot;
  assert.equal(typeof listed?.profiles, "object", "the harness lists its profiles");
  const found = [];
  await answering({
    profiles_snapshot: { ...listed, profiles: [...listed.profiles, IMPORTED] },
    profile_credential_requirements: [],
    import_profile_url: null,
  }, async () => {
    for (const typedSince of [null, "https://subscription.example/other"]) {
      await renderPage("profiles");
      await type(box(), SUBSCRIPTION);
      const answer = deferred();
      responses.import_profile_url = () => answer.promise;
      const before = made("import_profile_url").length;
      const importing = appModule.handleAction("import-profile");
      await waitForInvocation("import_profile_url", before);
      if (typedSince) await type(box(), typedSince);
      answer.resolve({ id: IMPORTED.id, name: IMPORTED.name, bytes: IMPORTED.bytes });
      found.push({ typedSince, ended: await ending(importing), url: made("import_profile_url").at(-1).args.url, box: box().value });
      Object.assign(state, { glassDialog: null, credentialSetup: null });
    }
  });
  assert.deepEqual(found, [
    { typedSince: null, ended: "ended", url: SUBSCRIPTION, box: "" },
    { typedSince: "https://subscription.example/other", ended: "ended", url: SUBSCRIPTION, box: "https://subscription.example/other" },
  ]);
});

test("the editor of a profile keeps its edits as a change of the engine draws the page again", async () => {
  await answering({ read_profile_text: STORED }, async () => {
    await openEditor();
    const typedIn = editor();
    await type(typedIn, EDITED);
    await engineChanged();
    assert.notEqual(editor(), typedIn, "the page drew a new editor");
    assert.equal(editor().value, EDITED);
  });
});

test("a refused save keeps the edits in the editor, and sends what was typed", async () => {
  await answering({
    read_profile_text: STORED,
    save_profile_text: () => Promise.reject(new Error("synthetic invalid profile")),
  }, async () => {
    await openEditor();
    await type(editor(), EDITED);
    await press("save-profile-editor", "synthetic invalid profile");
    assert.deepEqual(made("save_profile_text").at(-1).args, { id: PROFILE_ID, expectedDigest: STORED.digest, body: EDITED });
    assert.equal(editor().value, EDITED);
  });
});

test("the editor goes to the section it was opened at once, as it opens", async () => {
  const style = globalThis.getComputedStyle;
  globalThis.getComputedStyle = () => ({ lineHeight: "18px" });
  try {
    // As Edit route section opens it.
    state.profileInspector = { id: PROFILE_ID, mode: "edit", profile: { ...STORED }, focusKey: "route" };
    await renderPage("profiles");
    const opened = editor();
    const start = BODY.indexOf('"route":');
    assert.deepEqual([opened.focused, opened.selection], [true, [start, start + '"route":'.length]]);
    await type(opened, EDITED);
    await engineChanged();
    assert.notEqual(editor(), opened, "the page drew a new editor");
    assert.deepEqual([editor().focused, editor().selection], [false, null], "a later draw leaves the caret where the user put it");
  } finally {
    // Closed before its style goes: a draw that went to the section again
    // would read the style a frame later.
    state.profileInspector = null;
    await renderPage("profiles");
    if (style === undefined) delete globalThis.getComputedStyle;
    else globalThis.getComputedStyle = style;
  }
});
