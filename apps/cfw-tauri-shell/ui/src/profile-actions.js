// The Profiles page actions: importing, updating, editing and selecting profiles.
import { state } from "./state.js";
import { errorText, formatBytes } from "./text-format.js";
import { t } from "./i18n.js";
import { appendLog } from "./app-log.js";
import { isSubscriptionSource, readProfileSourceFile } from "./profile-import.js";
import { closeProfileInspector, focusProfileEditorSection, openProfileInspector, refreshProfileInspector } from "./profile-inspector.js";
import { offerDialog } from "./dialog-requests.js";

export function createProfileActions({
  renderPage, renderGlassOverlays, scheduleRender, runProfileMenuAction, invokeProfileChange, loadProfilesSnapshot,
  selectProfileById, reserveProfileSelection, openCredentialSetup, resolveProfileSource, openProfileContextMenu, showInvalidProfileSource,
}) {
  // What is typed in the import box. The page draws its markup again at each
  // render, and the box is drawn empty: what is typed is put back into it as
  // the page is bound. A node link carries the credentials that the import
  // moves into the vault, so it is kept out of the state and of the markup,
  // as the secrets typed for a profile's credentials are, and let go once it
  // is imported.
  let typedLink = "";
  let linkRevision = 0;

  async function selectAndCheckImport(select, offered, result) {
    try {
      await select(result.id);
    } catch (error) {
      appendLog("error", "profile", t("{action} failed: {error}", { action: t("Select"), error: errorText(error) }));
    }
    await checkCredentials(offered, result);
  }

  /// Asks for the credentials of the profile `result` that an action
  /// imported or saved, in the dialog that checks the vault for them, if
  /// the action may still open a dialog of its own (`offered`). Otherwise
  /// the log says how to check them.
  async function checkCredentials(offered, result) {
    if (offered()) {
      await openCredentialSetup(result.id);
    } else {
      appendLog("warning", "credentials", t("The credentials of {name} were not checked, as another dialog was asked for or is open. Open its context menu → Credentials to check them.", { name: result.name }));
    }
  }

  const actions = {
    // An update replaces what the editor shows, and what was typed there,
    // also while it ran: that was typed over the profile it replaced.
    "update-profile-from-inspector": async () => {
      const inspector = state.profileInspector;
      const id = inspector?.profile?.id ?? inspector?.id;
      if (!id) {
        appendLog("warning", "profile", t("No profile is open"));
      } else {
        await runProfileMenuAction("update", id);
        if (await refreshProfileInspector(inspector, id)) delete inspector.draft;
      }
      renderPage();
    },
    "import-profile": async () => {
      const offered = offerDialog(state);
      const revision = linkRevision;
      const url = typedLink.trim();
      if (!url) {
        appendLog("warning", "profile", t("A subscription URL or node link is required before import"));
      } else {
        const select = reserveProfileSelection();
        const subscription = isSubscriptionSource(url);
        const result = subscription
          ? await invokeProfileChange("import_profile_url", { url, name: null, activate: false })
          : await invokeProfileChange("import_profile_text", { name: null, body: url });
        // A link typed while it was imported stays in the box.
        if (linkRevision === revision) {
          typedLink = "";
          linkRevision += 1;
        }
        await loadProfilesSnapshot();
        appendLog("info", "profile", t("Profile imported: {name} ({value2})", { name: result.name, value2: formatBytes(result.bytes ?? 0) }));
        await selectAndCheckImport(select, offered, result);
      }
      renderPage();
    },
    "paste-profile-url": async () => {
      const revision = ++linkRevision;
      try {
        const text = await navigator.clipboard.readText();
        if (revision !== linkRevision) return;
        typedLink = text.trim();
        appendLog("info", "profile", t("Profile URL pasted from clipboard"));
      } catch (_error) {
        if (revision !== linkRevision) return;
        appendLog("warning", "profile", t("Clipboard read was refused"));
      }
      renderPage();
    },
    "import-profile-file": async () => {
      if (state.profileFileImporting) return;
      const input = document.querySelector("[data-profile-file]");
      const file = input?.files?.[0];
      if (!file) {
        input?.click();
        return;
      }
      const offered = offerDialog(state);
      const select = reserveProfileSelection();
      state.profileFileImporting = true;
      renderPage();
      try {
        const body = await readProfileSourceFile(file);
        const result = await invokeProfileChange("import_profile_text", { name: file.name, body });
        await loadProfilesSnapshot();
        appendLog("info", "profile", t("Local profile imported: {name} ({value2})", { name: result.name, value2: formatBytes(result.bytes ?? 0) }));
        await selectAndCheckImport(select, offered, result);
      } finally {
        input.value = "";
        state.profileFileImporting = false;
        renderPage();
      }
    },
    "update-all-profiles": async (action) => {
      let updated = 0;
      let failed = 0;
      let local = 0;
      let cleanupPending = 0;
      // A profile list never carries a subscription URL, so each profile is read
      // once here, on this explicit user action, to find the remote ones.
      for (const profile of [...state.profiles]) {
        const source = await resolveProfileSource(profile.id);
        if (source === undefined) {
          failed += 1;
          continue;
        }
        if (!source) {
          local += 1;
          continue;
        }
        try {
          const result = await invokeProfileChange("update_profile", { id: profile.id });
          updated += 1;
          if (result.credential_cleanup_pending) {
            cleanupPending += 1;
            appendLog(
              "warning",
              "profile",
              t("{name} updated. Old credentials are retained for recovery.{value2}", { name: profile.name, value2: result.credential_cleanup_error ? t(" Cleanup: {error}", { error: result.credential_cleanup_error }) : "" }),
            );
          }
        } catch (error) {
          failed += 1;
          appendLog("error", "profile", t("Update failed for {name}: {error}", { name: profile.name, error: errorText(error) }));
        }
      }
      await loadProfilesSnapshot();
      appendLog(
        failed ? "error" : "info",
        "profile",
        t("Update All completed: {updated} updated{value2}{value3}{value4}", { updated: updated, value2: failed ? t(", {count} failed", { count: failed }) : "", value3: cleanupPending ? t(", {count} cleanup pending", { count: cleanupPending }) : "", value4: local ? t(", {count} without a subscription URL", { count: local }) : "" }),
      );
      renderPage();
    },
    "save-profile-editor": async () => {
      const offered = offerDialog(state);
      const inspector = state.profileInspector;
      if (inspector?.mode !== "edit" || !inspector.profile?.id) {
        appendLog("warning", "profile", t("No profile editor is open"));
      } else {
        const { id, digest, body } = inspector.profile;
        const pressed = inspector.draft;
        const saved = pressed ?? body ?? "";
        const result = await invokeProfileChange("save_profile_text", { id, expectedDigest: digest, body: saved });
        // The host has committed this version even if the next read fails.
        if (state.profileInspector === inspector) inspector.profile = { ...inspector.profile, digest: result.digest, body: saved };
        await loadProfilesSnapshot();
        appendLog("info", "profile", t("Profile JSON saved: {value1}", { value1: formatBytes(result.bytes ?? 0) }));
        // What was typed while the save ran was typed over what it saved,
        // and stays on that. Once the profile changed after the save, as an
        // automatic update changes it, the next save is checked against what
        // this one stored and refused, never written over that change.
        if (await refreshProfileInspector(inspector, id)) {
          if (inspector.draft === pressed) delete inspector.draft;
          else if (inspector.profile.digest !== result.digest) inspector.profile = { ...inspector.profile, digest: result.digest, body: saved };
        }
        await checkCredentials(offered, result);
      }
      renderPage();
    },
    "close-profile-inspector": async () => {
      closeProfileInspector();
      renderPage();
    },
  };

  /// What is typed in the editor of the open profile is kept in its inspector
  /// until it is saved, and put back into the editor as the page draws it
  /// again; what is typed while a save runs stays after it. The editor goes
  /// to the section it was opened at as it is first drawn, and only then: a
  /// later draw leaves the caret where the user put it.
  function bindEditor() {
    const editor = document.querySelector("[data-profile-editor]");
    if (!editor) return;
    const inspector = state.profileInspector;
    if (inspector.draft !== undefined) editor.value = inspector.draft;
    editor.addEventListener("input", () => { inspector.draft = editor.value; });
    const key = inspector.focusKey;
    if (!key) return;
    inspector.focusKey = null;
    requestAnimationFrame(() => {
      if (state.profileInspector === inspector) focusProfileEditorSection(key);
    });
  }

  function bindPage() {
    const linkBox = document.querySelector("[data-profile-url]");
    if (linkBox) {
      linkBox.value = typedLink;
      linkBox.addEventListener("input", () => {
        typedLink = linkBox.value;
        linkRevision += 1;
      });
    }
    bindEditor();

    const profileFile = document.querySelector("[data-profile-file]");
    if (profileFile) {
      profileFile.addEventListener("change", () => {
        actions["import-profile-file"]().catch((error) => {
          appendLog("error", "profile", errorText(error));
          renderPage();
        });
      });
    }

    document.querySelectorAll("[data-profile-card]").forEach((card) => {
      card.addEventListener("click", async (event) => {
        // CFW: clicking the card selects it. Ignore clicks on action buttons/icons.
        if (event.target.closest("button, a, input, textarea, select")) return;
        const id = card.dataset.profileCard;
        if (!id) return;
        try {
          await selectProfileById(id);
        } catch (error) {
          appendLog("error", "profile", t("{action} failed: {error}", { action: t("Select"), error: errorText(error) }));
        }
        renderPage();
      });
      card.addEventListener("contextmenu", (event) => {
        event.preventDefault();
        event.stopPropagation();
        openProfileContextMenu(card.dataset.profileCard, event.clientX, event.clientY);
      });
    });

    document.querySelectorAll("[data-profile-action]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        const action = event.currentTarget.dataset.profileAction;
        const id = event.currentTarget.dataset.profileId;
        try {
          if (await openProfileInspector(id, action)) {
            appendLog("info", "profile", t("{action} opened for {id}", { action: action, id: id }));
          }
        } catch (error) {
          appendLog("error", "profile", t("{action} failed for {id}: {error}", { action: action, id: id, error: errorText(error) }));
        }
        renderPage();
      });
    });

    document.querySelectorAll("[data-invalid-profile-action]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        event.stopPropagation();
        const action = event.currentTarget.dataset.invalidProfileAction;
        const id = event.currentTarget.dataset.profileId;
        switch (action) {
          case "delete":
            state.glassDialog = { kind: "delete-invalid", id };
            renderGlassOverlays();
            return;
          case "show-source-url": {
            const name = state.invalidProfiles.find((item) => item.id === id)?.name ?? id;
            try {
              await showInvalidProfileSource(id);
            } catch (error) {
              appendLog("error", "profile", t("Could not read the subscription URL of {name}: {error}", { name: name, error: errorText(error) }));
            }
            renderPage();
            return;
          }
          default:
            appendLog("error", "profile", t("unknown profile menu action: {action}", { action: action }));
        }
      });
    });
  }

  /// Imports the profiles dropped on the window, one after another. The
  /// credentials of one it imported open only where no dialog was asked
  /// for since the drop and none is open, so those of one stay open as
  /// the next is imported.
  async function importDroppedProfiles(paths) {
    const offered = offerDialog(state);
    const select = reserveProfileSelection();
    for (const path of paths) {
      try {
        const result = await invokeProfileChange("import_profile_file", { path, name: null, activate: false });
        await loadProfilesSnapshot();
        appendLog("info", "profile", t("Dropped profile imported: {name} ({value2})", { name: result.name, value2: formatBytes(result.bytes ?? 0) }));
        await selectAndCheckImport(select, offered, result);
        scheduleRender();
      } catch (error) {
        appendLog("error", "profile", t("Drag-drop import failed: {error}", { error: errorText(error) }));
      }
    }
  }

  return { actions, bindPage, importDroppedProfiles };
}
