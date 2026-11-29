// The offer of an update that is withdrawn draws the pages that show it, as
// an offer that is announced does: General, with its badge, and the About
// page. Nobody announces a withdrawal, so the page draws them where the offer
// is withdrawn: as an opening of the download page ends, opened or not, and
// as the automatic check at startup fails. No other page is drawn.
import { dom, element, host, spy } from "./support/fake-host.mjs";
import { outcome } from "./support/outcome.mjs";
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { state } from "../src/state.js";
import { createUpdateController } from "../src/update-controller.js";
import { IDLE_UPDATE_INSTALL } from "../src/update-install.js";

const RELEASE = Object.freeze({
  available: true, current: "0.5.1", version: "0.5.2", notes: null, date: null,
  install: { supported: false, code: "unsupported_installation" },
});
const PAGES = ["general", "feedback", "profiles"];
// What each draw of the page saw offered: General and the About page are
// drawn once, with the offer withdrawn, and Profiles is not drawn.
const DRAWN = Object.freeze({ general: [false], feedback: [false], profiles: [] });

/// What became of `press`: "ended", or "still waiting" where it waits for an
/// answer no one gives.
const ended = async (press) => ((await outcome(press)) === "still waiting" ? "still waiting" : "ended");

beforeEach(() => {
  host.reset();
  dom.reset();
  state.payload = {
    product: { name: "Clash for Mac", version: "0.5.1", operating_system: "macos", license: "GPL-3.0", architecture: "arm64" },
    native_ui: {},
  };
  state.glassDialog = null;
  state.updateInfo = null;
  state.updateInstall = { ...IDLE_UPDATE_INSTALL };
  state.logs = [];
});

/// The update controller of the page showing `page`, offering the release
/// that a check of the app menu announced. Each draw of the page records
/// whether an update was offered as it drew.
function offering(page) {
  state.activePage = page;
  const saw = [];
  const view = { renderPage: spy(() => { saw.push(state.updateInfo.available); }), renderGlassOverlays: spy(), closeGlassDialog: spy(), saw };
  const controller = createUpdateController({ ...view, overlayOpen: () => false });
  controller.takeAnnouncedUpdate(RELEASE);
  assert.equal(state.updateInfo.version, "0.5.2", "the release is offered");
  return { controller, view };
}

/// Presses the button of the About dialog that opens the download page, which
/// the host answers with `answer`.
function openDownloadPage(controller, answer) {
  controller.openProductAboutDialog({ phase: "idle" });
  const button = element("button");
  dom.setAll("[data-glass-open-update]", [button]);
  controller.dialogs.bind();
  host.respond("open_available_update", answer);
  return button.fire("click");
}

test("an opening of the download page withdraws the offer as it ends, and draws the pages that show it", async () => {
  const drawn = {};
  for (const page of PAGES) {
    const { controller, view } = offering(page);
    const pressed = openDownloadPage(controller, { opened: true, installed: false, version: "0.5.2" });
    assert.equal(await ended(pressed), "ended");
    assert.deepEqual(host.argsOf("open_available_update").at(-1), { expectedVersion: "0.5.2" });
    assert.equal(state.updateInfo.available, false, `${page}: the host took the update it opened`);
    assert.equal(view.closeGlassDialog.count(), 1, `${page}: the About dialog closes`);
    drawn[page] = view.saw;
  }
  assert.deepEqual(drawn, DRAWN);
});

test("an opening of the download page that fails withdraws the offer, and draws the pages that show it", async () => {
  const drawn = {};
  for (const page of PAGES) {
    const { controller, view } = offering(page);
    const pressed = openDownloadPage(controller, new Error("no browser"));
    assert.equal(await ended(pressed), "ended");
    assert.deepEqual([state.updateInfo.available, state.updateInfo.error], [false, "no browser"], page);
    assert.equal(state.glassDialog?.payload?.update?.error, "no browser", `${page}: the About dialog says why`);
    drawn[page] = view.saw;
  }
  assert.deepEqual(drawn, DRAWN);
});

test("an automatic check at startup that fails withdraws an offer announced before it, and draws the pages that show it", async () => {
  const drawn = {};
  for (const page of PAGES) {
    const { controller, view } = offering(page);
    host.respond("check_for_updates", new Error("rate limited"));
    assert.equal(await ended(controller.checkAtStartup()), "ended");
    assert.deepEqual([state.updateInfo.available, state.updateInfo.error], [false, "rate limited"], page);
    assert.equal(state.logs[0]?.message, "Automatic update check failed: rate limited");
    drawn[page] = view.saw;
  }
  assert.deepEqual(drawn, DRAWN);
});

test("an automatic check at startup that finds an update draws nothing itself: its announcement does", async () => {
  const { controller, view } = offering("general");
  host.respond("check_for_updates", { ...RELEASE, version: "0.5.3" });
  assert.equal(await ended(controller.checkAtStartup()), "ended");
  assert.equal(state.updateInfo.version, "0.5.3");
  assert.deepEqual(view.saw, []);
});
