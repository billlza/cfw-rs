// A subscription that a background update saves again while the dashboard
// starts, before the dashboard listens for such updates, is shown as saved
// once the dashboard is ready: the host does not send again an event that no
// one listened for. A reload of the dashboard while background updates run
// meets this.
import assert from "node:assert/strict";
import test from "node:test";
import { OFFICE_SAVED } from "./support/startup-race.mjs";

process.env.CFM_TEST_STARTUP_RACE = "profile-saved";
const { bootstrapReady, renderPage, startupObservedEngine, state } = await import("./support/render-harness.mjs");

test("a subscription saved again while the dashboard starts is shown as saved once it is ready", async () => {
  assert.equal(bootstrapReady, true);
  assert.equal(startupObservedEngine.active, true, "the native work ended as in a start with the core running");
  const office = state.profiles.find(({ id }) => id === "office");
  assert.equal(office.updatedEpochSecs, OFFICE_SAVED.again);
  const card = (await renderPage("profiles")).match(/<article[^>]*data-profile-card="office"[\s\S]*?<\/article>/u)[0];
  assert.match(card, /\(a few seconds\)/u);
});
