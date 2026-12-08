// The dialog that migrates the selected legacy CFM subscription.
import { state } from "./state.js";
import { escapeHtml, errorText, formatBytes } from "./text-format.js";
import { invoke } from "./ipc.js";
import { t } from "./i18n.js";
import { appendLog } from "./app-log.js";
import { normalizeLegacyProfileMigrationOutcome, normalizeLegacyProfileMigrationPreview } from "./migration.js";
import { engineIsOff } from "./engine-identity.js";
import { REASONS } from "./reasons.js";
import { askForDialog } from "./dialog-requests.js";

export function createLegacyMigrationDialog({
  renderPage, renderGlassOverlays, closeGlassDialog, loadProfilesSnapshot, applyActiveProfile,
}) {
  function render(dialog) {
    if (dialog.kind === "legacy-profile-source") {
      const title = escapeHtml(t("Import from a copied legacy folder"));
      return `
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${title}">
          <h3>${title}</h3>
          <form data-glass-legacy-source>
            <p class="glass-dialog-copy">${escapeHtml(t("Enter the full path to the copied legacy configuration folder that contains cfw-settings.yaml and the profiles subfolder."))}</p>
            <label>${escapeHtml(t("Legacy folder path"))}
              <input name="sourceDirectory" value="${escapeHtml(dialog.directory ?? "")}" type="text" required autocomplete="off" spellcheck="false" ${dialog.busy ? "disabled" : ""} />
            </label>
            ${dialog.error ? `<p class="glass-dialog-copy" role="alert">${escapeHtml(dialog.error)}</p>` : ""}
            <div class="glass-dialog-actions">
              <button type="button" class="glass-btn ghost" data-glass-dismiss ${dialog.busy ? "disabled" : ""}>${escapeHtml(t("Cancel"))}</button>
              <button type="submit" class="glass-btn" ${dialog.busy ? "disabled" : ""}>${escapeHtml(t(dialog.busy ? "Checking…" : "Preview"))}</button>
            </div>
          </form>
        </div>
      `;
    }
    const preview = dialog.payload;
    const details = { size: formatBytes(preview.legacy_bytes), name: preview.name, host: preview.source_host };
    const explanation = state.payload?.product?.operating_system === "windows"
      ? t("Convert the {size} legacy YAML for “{name}” and keep {host} as the HTTPS update source. Credentials are stored in Windows protected storage.", details)
      : t("Convert the {size} legacy YAML snapshot saved on this Mac for “{name}”. Migration does not download a newer subscription; {host} is retained only as the HTTPS update source. The cached YAML is never executed, and the converted profile and Keychain credentials are validated before selection.", details);
    return (`
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${escapeHtml(t("Migrate legacy subscription"))}">
          <h3>${escapeHtml(t("Migrate selected legacy subscription"))}</h3>
          <p class="glass-dialog-copy">${escapeHtml(explanation)}</p>
          ${dialog.error ? `<p class="glass-dialog-copy" role="alert">${escapeHtml(dialog.error)}</p>` : ""}
          <div class="glass-dialog-actions">
            <button type="button" class="glass-btn ghost" data-glass-dismiss ${dialog.busy ? "disabled" : ""}>${escapeHtml(t("Cancel"))}</button>
            <button type="button" class="glass-btn" data-glass-legacy-migration-confirm data-preview-id="${escapeHtml(preview.preview_id)}" ${dialog.busy ? "disabled" : ""}>${dialog.busy ? t("Migrating…") : t("Import and select")}</button>
          </div>
        </div>
      `);
  }

  function bind() {
    const sourceForm = document.querySelector("[data-glass-legacy-source]");
    const directoryField = sourceForm?.querySelector('input[name="sourceDirectory"]');
    const sourceDialog = state.glassDialog;
    directoryField?.addEventListener("input", () => {
      if (sourceDialog?.kind === "legacy-profile-source" && state.glassDialog === sourceDialog) {
        sourceDialog.directory = directoryField.value;
      }
    });
    sourceForm?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const dialog = state.glassDialog;
      const directory = directoryField?.value.trim();
      if (dialog?.kind !== "legacy-profile-source" || dialog.busy || !directory) return;
      dialog.directory = directory;
      dialog.busy = true;
      dialog.error = null;
      renderGlassOverlays();
      await previewMigration(dialog);
      dialog.busy = false;
      if (state.glassDialog === dialog) renderGlassOverlays();
    });
    document.querySelectorAll("[data-glass-legacy-migration-confirm]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        const previewId = event.currentTarget.dataset.previewId;
        const dialog = state.glassDialog;
        if (!previewId || dialog?.kind !== "legacy-profile-migration" || dialog.busy) return;
        dialog.busy = true;
        dialog.error = null;
        renderGlassOverlays();
        let committed = false;
        try {
          const outcome = normalizeLegacyProfileMigrationOutcome(
            await invoke("commit_legacy_cfw_profile_migration", {
              previewId,
              confirmed: true,
            }),
          );
          committed = true;
          await loadProfilesSnapshot();
          await applyActiveProfile(t("migrating {name}", { name: outcome.name }));
          appendLog(
            "info",
            "migration",
            t(outcome.reused ? "{name} recovered, credentials verified, and selected" : "{name} imported, credentials verified, and selected", { name: outcome.name }),
          );
          state.legacyProfileMigrationPreview = null;
          closeGlassDialog(dialog);
        } catch (error) {
          const message = errorText(error);
          appendLog(
            "error",
            "migration",
            `${t(committed ? "Migrated profile staging failed" : "Legacy profile migration failed")}: ${message}`,
          );
          state.legacyProfileMigrationPreview = null;
          // The failure is said in the dialog it was confirmed in while that one
          // is open. Once it was dismissed the log says it, and nothing opens
          // over what the user opened since.
          if (state.glassDialog === dialog) {
            state.glassDialog = {
              kind: "info",
              payload: committed
                ? {
                  title: t("Profile migrated; activation failed"),
                  body: t("{message} Reload Profiles and review the selected staged profile; do not resubmit the consumed preview.", { message: message }),
                }
                : {
                  title: t("Legacy migration failed"),
                  body: t("{message} The one-shot preview is no longer trusted; preview the legacy profile again before retrying.", { message: message }),
                },
            };
            renderGlassOverlays();
          }
        }
        renderPage();
      });
    });
  }

  async function previewMigration(sourceDialog) {
    if (state.profilesUnavailableReason) {
      const message = t("Profile repository is unavailable: {profilesUnavailableReason}", { profilesUnavailableReason: state.profilesUnavailableReason });
      appendLog("error", "profile", message);
      if (sourceDialog) sourceDialog.error = message;
      renderPage();
      return;
    }
    if (!engineIsOff()) {
      appendLog("warning", "profile", REASONS.engineNotOff);
      if (sourceDialog) sourceDialog.error = REASONS.engineNotOff;
      renderPage();
      return;
    }
    const latest = askForDialog(state);
    const stillRequested = () => latest() && (!sourceDialog || state.glassDialog === sourceDialog);
    try {
      const request = sourceDialog
        ? invoke("preview_legacy_cfw_profile_migration", { sourceDirectory: sourceDialog.directory })
        : invoke("preview_legacy_cfw_profile_migration");
      const preview = normalizeLegacyProfileMigrationPreview(await request);
      if (!stillRequested()) return;
      state.legacyProfileMigrationPreview = preview.status === "ready" ? preview : null;
      if (preview.status === "ready") {
        state.glassDialog = { kind: "legacy-profile-migration", payload: preview, busy: false, error: null };
      } else if (preview.status === "not_subscription") {
        state.glassDialog = {
          kind: "info",
          payload: { title: t("Legacy profile is local"), body: preview.reason },
        };
      } else {
        state.glassDialog = {
          kind: "info",
          payload: { title: t("No selected legacy subscription"), body: t("The legacy settings file does not select a profile that can be migrated.") },
        };
      }
    } catch (error) {
      const message = errorText(error);
      appendLog("error", "migration", t("Legacy profile preview failed: {message}", { message: message }));
      if (!stillRequested()) return;
      if (sourceDialog) {
        sourceDialog.error = message;
      } else {
        state.glassDialog = { kind: "info", payload: { title: t("Legacy migration failed"), body: message } };
      }
    }
    renderGlassOverlays();
  }

  const actions = {
    "migrate-legacy-profiles": () => previewMigration(),
    "migrate-copied-legacy-profiles": () => {
      askForDialog(state);
      state.glassDialog = { kind: "legacy-profile-source", directory: "", busy: false, error: null };
      renderGlassOverlays();
    },
  };

  return { dialogs: { kinds: ["legacy-profile-migration", "legacy-profile-source"], render, bind }, actions };
}
