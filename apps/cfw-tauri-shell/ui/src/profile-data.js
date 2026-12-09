// The profile repository as the dashboard sees it: the profile list, the
// selected profile's saved policy, and the commands that change profiles.
import { state, runtime } from "./state.js";
import { errorText, formatBytes, formatRelativeUpdated } from "./text-format.js";
import { invoke } from "./ipc.js";
import { t } from "./i18n.js";
import { appendLog } from "./app-log.js";
import { savedProfilePolicy } from "./profile-policy.js";
import { loadControllerSnapshot } from "./controller-reads.js";

export function createProfileData({ cancelDelayTest, loadProvidersSnapshot, beginProviderProfileChange,
  providerSelectionChanged, loadEngineStatus, loadRuntimeProjection }) {
  // For each profile, how often the subscription URL read for it was dropped.
  // A read that began before the last drop may answer for a changed URL.
  const sourceDrops = new Map();
  // For each profile, the changes of its subscription URL being saved, each
  // a promise that settles when its change has ended.
  const sourceChanges = new Map();

  /// A profile's subscription URL: `null` for a local profile, `undefined`
  /// when it could not be read. It is read once and kept on the profile that
  /// the list shows, also when the list was read again meanwhile. A read
  /// waits until no change of the URL is being saved, and one that began
  /// before a change is made again after it.
  async function resolveProfileSource(id) {
    for (;;) {
      while (sourceChanges.has(id)) await Promise.all(sourceChanges.get(id));
      const profile = state.profiles.find((item) => item.id === id);
      if (!profile) return undefined;
      if (profile.sourceUrl !== undefined) return profile.sourceUrl;
      const drops = sourceDrops.get(id) ?? 0;
      let sourceUrl;
      let sourceError = null;
      try {
        const text = await invoke("read_profile_text", { id });
        sourceUrl = text?.source_url ?? null;
      } catch (error) {
        sourceError = errorText(error);
      }
      if ((sourceDrops.get(id) ?? 0) !== drops) continue;
      const shown = state.profiles.find((item) => item.id === id);
      if (!shown) return undefined;
      if (shown.sourceUrl !== undefined) return shown.sourceUrl;
      if (sourceError) appendLog("error", "profile", t("Could not read {name} source metadata: {sourceError}", { name: shown.name, sourceError }));
      Object.assign(shown, { sourceUrl, sourceError });
      return sourceUrl;
    }
  }

  /// Drops the subscription URL read of a profile, so the next menu or dialog
  /// reads the stored one instead of offering the old one to be saved back.
  function forgetProfileSource(id) {
    sourceDrops.set(id, (sourceDrops.get(id) ?? 0) + 1);
    const profile = state.profiles.find((item) => item.id === id);
    if (!profile) return;
    profile.sourceUrl = undefined;
    profile.sourceError = null;
  }

  /// Saves a change of a profile's subscription URL with `save`. The URL read
  /// before is dropped while the change runs, so no menu or dialog opened
  /// meanwhile offers it to be saved back, and a read of the URL waits for
  /// every change being saved, whichever ends first. A refused change puts the
  /// URL read before back; after a saved one, the stored URL is read again.
  async function saveProfileSource(id, save) {
    const before = state.profiles.find((item) => item.id === id);
    const known = { sourceUrl: before?.sourceUrl, sourceError: before?.sourceError ?? null };
    forgetProfileSource(id);
    const drops = sourceDrops.get(id);
    let ended;
    const change = new Promise((resolve) => { ended = resolve; });
    const changes = sourceChanges.get(id) ?? new Set();
    sourceChanges.set(id, changes.add(change));
    try {
      return await save();
    } catch (error) {
      const shown = state.profiles.find((item) => item.id === id);
      if (shown && sourceDrops.get(id) === drops) Object.assign(shown, known);
      throw error;
    } finally {
      changes.delete(change);
      if (!changes.size) sourceChanges.delete(id);
      ended();
    }
  }

  /// Applies the selected profile.
  ///
  /// With the engine running this restarts it onto a freshly projected
  /// configuration; with the engine Off the projection is validated and staged,
  /// which the log line states rather than implying a configuration was pushed.
  async function applyActiveProfile(context) {
    const applied = await invoke("apply_active_profile");
    appendLog(
      "info",
      "profile",
      t("{name}: projection {value2} ({value3}){value4}", { name: applied.name, value2: applied.applied ? t("applied and engine restarted") : t("validated and staged (engine is off)"), value3: formatBytes(applied.bytes ?? 0), value4: context ? t(" after {context}", { context }) : "" }),
    );
    await loadRuntimeProjection();
    return applied;
  }

  async function invokeProfileChange(command, args) {
    const endProviderProfileChange = beginProviderProfileChange();
    try {
      const result = await invoke(command, args);
      if (result?.reset_proxy_groups?.length) {
        appendLog("warning", "profile", t("Saved nodes were removed from these groups; the new defaults apply: {value1}", { value1: result.reset_proxy_groups.join(", ") }));
      }
      return result;
    } finally {
      try {
        await loadProfilesSnapshot();
        await loadEngineStatus();
        if (state.engine.active) await loadControllerSnapshot();
        await loadRuntimeProjection();
      } finally {
        endProviderProfileChange();
      }
    }
  }

  let selectionIntent = 0;
  let selectionQueue = Promise.resolve();

  function reserveProfileSelection() {
    // An import can finish after a later click. Only the newest intent may
    // start a selection, and each admitted selection finishes its read-back
    // before the next one decides whether its target is already active.
    const intent = ++selectionIntent;
    return (id) => {
      const selected = selectionQueue.then(async () => {
        if (intent !== selectionIntent) return false;
        const profile = state.profiles.find((item) => item.id === id);
        if (!profile) throw new Error(t("profile not found: {id}", { id: id }));
        if (profile.active) {
          appendLog("info", "profile", t("{name} is already active", { name: profile.name }));
          return false;
        }
        await invokeProfileChange("select_profile", { id });
        appendLog("info", "profile", t("{name} selected", { name: profile.name }));
        return true;
      });
      selectionQueue = selected.catch(() => {});
      return selected;
    };
  }

  function selectProfileById(id) {
    return reserveProfileSelection()(id);
  }

  async function loadSavedProfilePolicy() {
    if (state.toggles.testingDelays) cancelDelayTest();
    const previous = state.savedProfilePolicy;
    const previousBody = runtime.savedProfilePolicyBody;
    const epoch = ++runtime.savedProfilePolicyEpoch;
    const active = state.profiles.find((profile) => profile.active);
    state.savedProfilePolicy = null;
    state.savedProfilePolicyError = null;
    if (!active) return;
    try {
      const text = await invoke("read_profile_text", { id: active.id });
      if (epoch !== runtime.savedProfilePolicyEpoch) return;
      if (text?.id !== active.id) throw new TypeError("saved profile identity changed");
      state.savedProfilePolicy = savedProfilePolicy(text);
      if (previous?.profileId !== text.id || previousBody !== text.body) {
        cancelDelayTest();
        state.proxyDelayResults.clear();
        state.proxyGroupHideTimeouts.clear();
        state.proxyDelayGroup = null;
        state.proxyDelayMessage = null;
      }
      runtime.savedProfilePolicyBody = text.body;
      for (const group of state.savedProfilePolicy.groups) {
        for (const node of group.options) {
          const measured = state.proxyDelayResults.get(node.name);
          if (measured) Object.assign(node, measured);
        }
      }
    } catch (error) {
      if (epoch !== runtime.savedProfilePolicyEpoch) return;
      state.savedProfilePolicyError = errorText(error);
      appendLog("error", "profile", state.savedProfilePolicyError);
    }
  }

  /// The repository lists validated profiles and, separately, stored profiles
  /// that fail current validation. A malformed snapshot is a repository error.
  function parseProfilesSnapshot(snapshot) {
    if (!Array.isArray(snapshot?.profiles) || !Array.isArray(snapshot?.invalid_profiles)) {
      throw new TypeError("profile snapshot is malformed");
    }
    for (const profile of [...snapshot.profiles, ...snapshot.invalid_profiles]) {
      if (profile.source_kind !== "local" && profile.source_kind !== "subscription") {
        throw new TypeError("profile snapshot has an invalid source kind");
      }
    }
    for (const profile of snapshot.invalid_profiles) {
      if (typeof profile.error !== "string" || !profile.error || typeof profile.selected !== "boolean") {
        throw new TypeError("an invalid profile in the snapshot has no validation error");
      }
    }
    return snapshot;
  }

  // The reads of the profile list are numbered as they are asked, and the
  // page takes the answer to the last one. A read is asked for again once a
  // profile may have been imported, selected, saved or removed, so an earlier
  // answer that comes after it would put back the list as it was before, and
  // an earlier failure would empty it.
  let profileReads = 0;

  async function loadProfilesSnapshot() {
    const read = ++profileReads;
    try {
      const { profiles, invalid_profiles: invalidProfiles } = parseProfilesSnapshot(await invoke("profiles_snapshot"));
      if (read !== profileReads) return false;
      const previousProfileId = state.profiles.find((profile) => profile.active)?.id ?? null;
      const known = new Map(state.profiles.map((profile) => [profile.id, profile]));
      state.profiles = profiles.map((profile) => ({
        id: profile.id,
        name: profile.name,
        updated: profile.updated_epoch_secs
          ? formatRelativeUpdated(profile.updated_epoch_secs)
          : t("unknown"),
        updatedEpochSecs: profile.updated_epoch_secs ?? null,
        sourceKind: profile.source_kind,
        active: Boolean(profile.active),
        // A profile list carries no subscription URL, because it can bear an
        // access token. `undefined` means "not published in a list"; it is
        // resolved by an explicit single-profile read.
        sourceUrl: known.get(profile.id)?.sourceUrl,
        sourceError: known.get(profile.id)?.sourceError ?? null,
      }));
      state.invalidProfiles = invalidProfiles.map((profile) => ({
        id: profile.id,
        name: profile.name,
        updated: profile.updated_epoch_secs
          ? formatRelativeUpdated(profile.updated_epoch_secs)
          : t("unknown"),
        sourceKind: profile.source_kind,
        selected: profile.selected,
        error: profile.error,
      }));
      if (previousProfileId !== (state.profiles.find((profile) => profile.active)?.id ?? null)) providerSelectionChanged();
      state.profilesUnavailableReason = null;
      await loadSavedProfilePolicy();
      await loadProvidersSnapshot();
      if (state.credentialSetup && !state.profiles.some(({ id }) => id === state.credentialSetup.profileId)) {
        state.credentialSetup = null;
      }
      return true;
    } catch (error) {
      if (read !== profileReads) return false;
      state.profiles = [];
      state.invalidProfiles = [];
      providerSelectionChanged();
      runtime.savedProfilePolicyEpoch += 1;
      state.savedProfilePolicy = null;
      state.savedProfilePolicyError = errorText(error);
      state.profilesUnavailableReason = errorText(error);
      appendLog("error", "profile", state.profilesUnavailableReason);
      return false;
    }
  }

  return {
    loadProfilesSnapshot, loadSavedProfilePolicy, resolveProfileSource, saveProfileSource, invokeProfileChange, selectProfileById, reserveProfileSelection,
    applyActiveProfile,
  };
}
