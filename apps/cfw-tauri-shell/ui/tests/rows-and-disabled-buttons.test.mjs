// The look of two things on the dashboard's pages. A row of General with
// nothing beside its text, such as a notice or the reason a control is
// refused, gives the text the whole row rather than the column of a row's
// name. A button that cannot be used looks it, and no hover look of a usable
// button reaches it.
import "./support/fake-host.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { renderRowReason } from "../src/controls.js";
import { renderObservationRecheckNotice, renderStartupRecoveryNotice } from "../src/engine-notices.js";
import { runtime, state } from "../src/state.js";
import { renderUnreadableSettingsNotice } from "../src/unreadable-settings.js";
import { readStylesheet, stylesheetRules } from "./support/stylesheet.mjs";

const VOID_ELEMENTS = new Set(["br", "hr", "img", "input", "wbr"]);

/// The cells of each row of General in `markup`: for each element of class
/// `cfw-row`, the classes of each element directly inside it.
function rowCells(markup) {
  const rows = [];
  const open = [];
  for (const [, closing, name, attributes] of markup.matchAll(/<(\/?)([a-z][a-z0-9]*)\b([^>]*)>/gu)) {
    if (closing) {
      assert.equal(open.pop()?.name, name, `</${name}> ends the element it closes`);
      continue;
    }
    const classes = /\bclass="([^"]*)"/u.exec(attributes)?.[1].trim() ?? "";
    open.at(-1)?.cells?.push(classes);
    const cells = classes.split(/\s+/u).includes("cfw-row") ? [] : null;
    if (cells) rows.push(cells);
    if (!VOID_ELEMENTS.has(name)) open.push({ name, cells });
  }
  assert.deepEqual(open, [], "every element is closed");
  return rows;
}

/// What a selector selects, without its ancestors: its last compound.
const subject = (selector) => selector.split(/\s*[>+~]\s*|\s+/u).at(-1);
/// The classes that a compound requires, without those it excludes.
const classesOf = (compound) =>
  [...compound.replace(/:not\([^)]*\)/gu, "").matchAll(/\.([\w-]+)/gu)].map(([, name]) => name);

const SPANNING = ".cfw-row > .cfw-row-left:only-child";

test("a row of General with nothing beside its text gives the text the whole row", async () => {
  const reason = "native startup failed: the listener port 7890 is taken";
  const { exhausted } = runtime.startupRecovery;
  const { unreadableSettings } = state;
  const rows = {};
  try {
    rows["the reason a control is refused"] = renderRowReason(reason);
    rows["a recheck of the core"] = renderObservationRecheckNotice(reason);
    runtime.startupRecovery.exhausted = false;
    rows["a startup recovery under way"] = renderStartupRecoveryNotice(reason);
    runtime.startupRecovery.exhausted = true;
    rows["a startup recovery that needs the user"] = renderStartupRecoveryNotice(reason);
    state.unreadableSettings = { files: [{ file: "network", reason, replaceable: true }], error: null };
    rows["saved settings that cannot be read"] = renderUnreadableSettingsNotice();
    state.unreadableSettings = { files: [], error: reason };
    rows["saved settings that could not be checked"] = renderUnreadableSettingsNotice();
  } finally {
    runtime.startupRecovery.exhausted = exhausted;
    state.unreadableSettings = unreadableSettings;
  }
  for (const [name, markup] of Object.entries(rows)) {
    assert.deepEqual(rowCells(markup), [["cfw-row-left"]], `${name}: one row, whose text is its only cell`);
  }

  // A row is a grid, and its only cell spans both of its columns at every
  // size of the window.
  const rules = stylesheetRules(await readStylesheet());
  assert.deepEqual(
    rules.filter(({ selectors }) => selectors.includes(SPANNING)).map(({ declarations, media }) => ({ declarations, media })),
    [{ declarations: { "grid-column": "1 / -1" }, media: null }],
  );
  for (const { selectors, declarations } of rules) {
    for (const selector of selectors) {
      const classes = classesOf(subject(selector));
      if (classes.includes("cfw-row") && "display" in declarations) {
        assert.equal(declarations.display, "grid", selector);
      }
      if (classes.includes("cfw-row-left") && selector !== SPANNING) {
        const placed = Object.keys(declarations).filter((property) => /^grid-(area|column|row)/u.test(property));
        assert.deepEqual(placed, [], `${selector} places the cell of a row's name`);
      }
    }
  }
});

/// The kinds of button that the pages draw disabled, by class.
const DISABLED_KINDS = [
  "button", "cfw-big-button", "cfw-node-card", "cfw-text-button", "glass-btn", "glass-menu-item",
  "profile-card-apply", "proxy-tool",
];

test("a button that cannot be used looks it, and no hover look of a usable button reaches it", async () => {
  const rules = stylesheetRules(await readStylesheet());
  const disabled = rules.filter(({ selectors }) => selectors.includes("button:disabled"));
  assert.equal(disabled.length, 1, "one rule draws every disabled button");
  assert.equal(disabled[0].media, null);
  assert.equal(disabled[0].declarations.cursor, "not-allowed");
  assert.ok(Number(disabled[0].declarations.opacity) < 1, "a disabled button is dimmed");
  const pointer = rules.findIndex(({ selectors, declarations }) => selectors.includes("button") && "cursor" in declarations);
  assert.ok(pointer >= 0 && pointer < rules.indexOf(disabled[0]), "it follows the pointer of a usable button");
  // A kind of button with a disabled look of its own dims it too and never
  // shows the pointer.
  for (const { selectors, declarations } of rules) {
    for (const selector of selectors.filter((value) => value.replace(/:not\([^)]*\)/gu, "").includes(":disabled"))) {
      if ("opacity" in declarations) assert.ok(Number(declarations.opacity) < 1, selector);
      assert.notEqual(declarations.cursor, "pointer", selector);
    }
  }
  // Each hover look of a kind of button that can be disabled leaves a
  // disabled one alone, inside :where() so that its rule weighs in the
  // cascade as it would without it, and a usable button looks as before.
  const hovers = rules.flatMap(({ selectors }) => selectors).filter((selector) => {
    const compound = subject(selector);
    return compound.includes(":hover") && classesOf(compound).some((name) => DISABLED_KINDS.includes(name));
  });
  assert.ok(hovers.length > 0, "the stylesheet has hover looks of such buttons");
  for (const selector of hovers) assert.match(subject(selector), /:hover:where\(:not\(:disabled\)\)$/u, selector);
});
