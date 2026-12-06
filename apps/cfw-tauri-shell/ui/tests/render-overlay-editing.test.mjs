// A dialog that draws itself again keeps the field the user is typing in, as
// a render of the page does: the field drawn in its place is focused, with
// the caret where it was, and a draw that comes while an input method
// composes in it waits for the composition to end. The render of the page
// that follows a dialog opened or closed by itself knows that it is open or
// closed, and keeps the field too. A WebView makes the fields again from the
// markup at each draw: one it replaces leaves the document, and its focus goes
// to the body of the document. This file draws the fields of the page and of
// its overlays so. support/render-harness.mjs keeps one stand-in for each
// selector.
import assert from "node:assert/strict";
import test, { afterEach } from "node:test";
import {
  appModule, deferred, dispatchDocumentEvent, documentStub, emit, glassRoot, interactiveElement, invocationDetails,
  page, querySelectorAllElements, querySelectorElements, renderPage, responses, state, waitForInvocation,
} from "./support/render-harness.mjs";

const ANSWER = Object.freeze({ answers: ["192.0.2.1"] });

// The fields drawn on the page and in its overlays, by the attribute that the
// page finds each by, and the buttons bound with them.
const FIELD_KEYS = ["data-glass-dns-name", "data-glass-dns-type", "data-profile-url"];
const BUTTON_KEYS = ["data-glass-dns-confirm"];
const drawn = new Map([[page, []], [glassRoot, []]]);
// How often the page and its overlays have each been drawn.
const draws = new Map([[page, 0], [glassRoot, 0]]);

/// Text as the HTML parser reads it, with the references the page escaped
/// decoded.
const decode = (text) => text.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"')
  .replaceAll("&#039;", "'").replaceAll("&amp;", "&");

/// The attributes of a tag's markup, by name.
function attributesOf(markup) {
  return new Map([...markup.matchAll(/([a-z][a-z-]*)(?:="([^"]*)")?/gu)].map(([, name, value = ""]) => [name, decode(value)]));
}

/// A field as a WebView draws it from its markup: it takes the focus as the
/// user puts it there, and the caret.
function drawnField(root, tag, attributes, value) {
  const field = interactiveElement(tag);
  const names = [...attributes.keys()];
  Object.assign(field, {
    type: "text",
    isConnected: true,
    value,
    selectionStart: value.length,
    selectionEnd: value.length,
    selectionDirection: "none",
    getAttributeNames: () => names,
    getAttribute: (name) => attributes.get(name) ?? null,
    closest: (selector) => (selector === "#glass-menu-root, #page" ? root : null),
    focus() { documentStub.activeElement = field; },
    setSelectionRange(start, end, direction = "none") {
      Object.assign(field, { selectionStart: start, selectionEnd: end, selectionDirection: direction });
    },
  });
  return field;
}

function parse(root, html) {
  const fields = [];
  for (const [, tag, markup, text] of html.matchAll(/<(input|textarea)\b([^>]*)>(?:([^<]*)<\/textarea>)?/gu)) {
    const attributes = attributesOf(markup);
    if (!FIELD_KEYS.some((key) => attributes.has(key))) continue;
    fields.push(drawnField(root, tag, attributes, tag === "textarea" ? decode(text ?? "") : attributes.get("value") ?? ""));
  }
  return fields;
}

for (const root of [page, glassRoot]) {
  let markup = "";
  Object.defineProperty(root, "innerHTML", {
    configurable: true,
    get: () => markup,
    set(html) {
      markup = html;
      draws.set(root, draws.get(root) + 1);
      if (drawn.get(root).includes(documentStub.activeElement)) documentStub.activeElement = documentStub.body;
      for (const replaced of drawn.get(root)) replaced.isConnected = false;
      drawn.set(root, parse(root, html));
      for (const key of FIELD_KEYS) {
        const found = [...drawn.values()].flat().filter((node) => node.getAttribute(key) !== null);
        querySelectorAllElements.set(`[${key}]`, found);
        if (found.length) querySelectorElements.set(`[${key}]`, found[0]);
        else querySelectorElements.delete(`[${key}]`);
      }
      if (root === glassRoot) {
        for (const key of BUTTON_KEYS) querySelectorAllElements.set(`[${key}]`, html.includes(key) ? [interactiveElement()] : []);
      }
    },
  });
  root.querySelectorAll = (selector) => (selector === "*"
    ? drawn.get(root)
    : drawn.get(root).filter((field) => field.tagName.toLowerCase() === selector));
}
documentStub.activeElement = documentStub.body;

const field = (selector) => querySelectorElements.get(selector) ?? querySelectorAllElements.get(selector)?.[0];
const made = (command) => invocationDetails.filter((entry) => entry.command === command).length;

/// The user puts the focus in `node`, types `text` and leaves the caret at
/// `caret`.
async function typeAt(node, text, caret) {
  node.focus();
  node.value = text;
  await node.trigger("input");
  node.setSelectionRange(caret, caret);
}

/// The page drawn again, as a change of the engine draws it.
const engineChanged = () => emit("cfw://engine-event", { type: "snapshot_changed" });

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

/// Asks the open DNS query with the host's answer held, and returns the press
/// and the answer to give.
async function askQuery() {
  const answer = deferred();
  responses.dns_query = () => answer.promise;
  const before = made("dns_query");
  const pressed = field("[data-glass-dns-confirm]").trigger("click");
  await waitForInvocation("dns_query", before);
  return { pressed, answer };
}

/// Where the focus is, as the user would see it: in the field drawn for
/// `selector`, and where its caret is.
function focusIn(selector) {
  const now = field(selector);
  return { focused: documentStub.activeElement === now, caret: [now.selectionStart, now.selectionEnd] };
}

// The user empties the import box and closes what is open.
afterEach(async () => {
  delete responses.dns_query;
  Object.assign(state, { glassDialog: null });
  await renderPage("profiles");
  const box = field("[data-profile-url]");
  box.value = "";
  await box.trigger("input");
  documentStub.activeElement = documentStub.body;
  await renderPage("profiles");
});

test("a dialog that draws itself again keeps the field being typed in, with its caret", async () => {
  await renderPage("profiles");
  await appModule.handleAction("dns-query");
  const name = field("[data-glass-dns-name]");
  await typeAt(name, "example.test", 4);
  const { pressed, answer } = await askQuery();
  answer.resolve(ANSWER);
  assert.equal(await ending(pressed), "ended");
  assert.match(glassRoot.innerHTML, /192\.0\.2\.1/u, "the answer is shown");
  assert.notEqual(field("[data-glass-dns-name]"), name, "the dialog drew a new field");
  assert.deepEqual(focusIn("[data-glass-dns-name]"), { focused: true, caret: [4, 4] });
});

test("the first render of the page after a dialog opened by itself keeps the field being typed in", async () => {
  await renderPage("profiles");
  await appModule.handleAction("dns-query");
  const name = field("[data-glass-dns-name]");
  await typeAt(name, "example.test", 4);
  await engineChanged();
  assert.notEqual(field("[data-glass-dns-name]"), name, "the page drew a new field");
  assert.deepEqual(focusIn("[data-glass-dns-name]"), { focused: true, caret: [4, 4] });
});

test("the first render of the page after a dialog closed by itself keeps the field of the page being typed in", async () => {
  await renderPage("profiles");
  await appModule.handleAction("dns-query");
  await engineChanged();
  await dispatchDocumentEvent("keydown", { key: "Escape" });
  assert.equal(state.glassDialog, null, "Escape closed the query");
  const box = field("[data-profile-url]");
  await typeAt(box, "https://subscription.example/sub", 8);
  await engineChanged();
  assert.notEqual(field("[data-profile-url]"), box, "the page drew a new box");
  assert.deepEqual(focusIn("[data-profile-url]"), { focused: true, caret: [8, 8] });
});

test("a dialog that draws itself again while a composition is under way in it waits for the composition to end", async () => {
  await renderPage("profiles");
  await appModule.handleAction("dns-query");
  const name = field("[data-glass-dns-name]");
  await typeAt(name, "example.test", 12);
  const { pressed, answer } = await askQuery();
  await dispatchDocumentEvent("compositionstart", { target: name });
  try {
    answer.resolve(ANSWER);
    assert.equal(await ending(pressed), "ended");
    assert.equal(field("[data-glass-dns-name]"), name, "the field being composed in is not replaced");
  } finally {
    await dispatchDocumentEvent("compositionend", { target: name });
  }
  assert.match(glassRoot.innerHTML, /192\.0\.2\.1/u, "the answer is shown once the composition ends");
  assert.deepEqual(focusIn("[data-glass-dns-name]"), { focused: true, caret: [12, 12] });
});

test("a dialog that opens while an input method composes on the page is drawn at once", async () => {
  await renderPage("profiles");
  const box = field("[data-profile-url]");
  await typeAt(box, "https://subscription.example/sub", 8);
  await dispatchDocumentEvent("compositionstart", { target: box });
  try {
    await appModule.handleAction("dns-query");
    assert.ok(field("[data-glass-dns-name]"), "the query is drawn");
    assert.equal(field("[data-profile-url]"), box, "the box being composed in is not replaced");
  } finally {
    await dispatchDocumentEvent("compositionend", { target: box });
  }
});

test("a render of the page put off while a dialog's field composes is done once the dialog is dismissed", async () => {
  await renderPage("profiles");
  await appModule.handleAction("dns-query");
  const name = field("[data-glass-dns-name]");
  await typeAt(name, "example.test", 12);
  await dispatchDocumentEvent("compositionstart", { target: name });
  try {
    const before = draws.get(page);
    await engineChanged();
    assert.equal(draws.get(page), before, "the page waits while the field composes");
    await dispatchDocumentEvent("keydown", { key: "Escape" });
    assert.equal(state.glassDialog, null, "Escape closed the query");
    assert.equal(draws.get(page), before + 1, "the page is drawn once the dialog is gone");
  } finally {
    await dispatchDocumentEvent("compositionend", { target: name });
  }
});

test("a composition in a field of the page goes on while a dialog opens, and the page waits for it", async () => {
  await renderPage("profiles");
  const box = field("[data-profile-url]");
  await typeAt(box, "https://subscription.example/sub", 8);
  await dispatchDocumentEvent("compositionstart", { target: box });
  const before = draws.get(page);
  try {
    await engineChanged();
    await appModule.handleAction("dns-query");
    assert.ok(field("[data-glass-dns-name]"), "the query is drawn");
    await engineChanged();
    assert.equal(draws.get(page), before, "the page waits while its field composes");
    assert.equal(field("[data-profile-url]"), box, "the box being composed in is not replaced");
  } finally {
    await dispatchDocumentEvent("compositionend", { target: box });
  }
  assert.equal(draws.get(page), before + 1, "the page is drawn once the composition ends");
});
