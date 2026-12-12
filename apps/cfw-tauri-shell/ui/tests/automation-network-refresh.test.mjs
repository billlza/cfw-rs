import { dom, element, settle, spy } from "./support/fake-host.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { createAutomationSettingsUI } from "../src/automation-settings.js";

function snapshot(name) {
  return {
    settings: { shortcuts: [], network_enabled: false, network_rules: [] },
    revision: "stored-" + name, error: null, network_error: null,
    network: { kind: "wired", interface: name, ssid: null },
  };
}

async function editor() {
  dom.reset();
  const state = { payload: { product: { operating_system: "windows" } } };
  const renderPage = spy();
  const refreshButton = dom.setAll("[data-network-refresh]", [element("button")])[0];
  let nextRead;
  const ui = createAutomationSettingsUI({
    state, renderPage, appendLog: spy(), dismissOtherDialogs: spy(),
    invoke(command) {
      if (command === "write_automation_settings") throw new Error("save-conflict");
      assert.equal(command, "read_automation_settings");
      return nextRead?.promise ?? snapshot("first-interface");
    },
  });
  await ui.open();
  ui.bindDialog();
  function refresh() {
    const response = Promise.withResolvers();
    nextRead = response;
    const click = refreshButton.fire("click");
    nextRead = undefined;
    return async (value) => {
      if (value instanceof Error) response.reject(value);
      else response.resolve(value);
      await click;
      await settle();
    };
  }
  return { ui, state, renderPage, refresh };
}

test("the latest network refresh owns both the displayed observation and its failure", async () => {
  const { ui, state, refresh } = await editor();
  state.automationDialog.draft.shortcuts.toggle_core = "Control+F9";
  for (const stale of [snapshot("old-interface"), new Error("old-rejection")]) {
    const first = refresh();
    const last = refresh();
    await last(snapshot("new-interface"));
    await first(stale);
    assert.match(ui.renderDialog(), /new-interface/);
    assert.doesNotMatch(ui.renderDialog(), /old-interface|old-rejection/);
  }
  const first = refresh();
  const last = refresh();
  await last(new Error("latest-query-failed"));
  await first(snapshot("obsolete-success"));
  assert.match(ui.renderDialog(), /latest-query-failed/);
  assert.doesNotMatch(ui.renderDialog(), /obsolete-success/);
  assert.equal(state.automationDialog.snapshot.revision, "stored-first-interface");
  assert.equal(state.automationDialog.draft.shortcuts.toggle_core, "Control+F9");
});

test("a successful network retry clears its error and preserves an independent save error", async () => {
  const { ui, state, refresh } = await editor();
  await ui.save();
  assert.match(ui.renderDialog(), /save-conflict/);
  await refresh()(new Error("read-failed"));
  assert.match(ui.renderDialog(), /read-failed/);
  await refresh()({ ...snapshot("wifi"), network: {
    kind: "wifi", interface: "Wireless adapter", ssid: null, ssid_issue: { kind: "permission_denied" },
  } });
  assert.match(ui.renderDialog(), /Wireless adapter/);
  assert.match(ui.renderDialog(), /data-wifi-permission/);
  assert.doesNotMatch(ui.renderDialog(), /read-failed/);
  await refresh()(snapshot("recovered-interface"));
  const html = ui.renderDialog();
  assert.match(html, /recovered-interface/);
  assert.match(html, /save-conflict/);
  assert.doesNotMatch(html, /read-failed|Wireless adapter|data-wifi-permission/);
  assert.equal(state.automationDialog.snapshot.revision, "stored-first-interface");
});

test("a late network reply from a dismissed editor leaves its replacement alone", async () => {
  const { ui, refresh, renderPage } = await editor();
  const old = refresh();
  ui.close();
  await ui.open();
  const before = renderPage.calls.length;
  await old(new Error("dismissed-editor"));
  assert.doesNotMatch(ui.renderDialog(), /dismissed-editor/);
  assert.match(ui.renderDialog(), /first-interface/);
  assert.equal(renderPage.calls.length, before);
});
