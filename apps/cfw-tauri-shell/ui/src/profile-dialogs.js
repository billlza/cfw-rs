// The dialogs that act on one profile: copy, edit its name and URL, delete,
// and show the subscription URL of an invalid profile.
import { state } from "./state.js";
import { escapeHtml, errorText } from "./text-format.js";
import { invoke } from "./ipc.js";
import { t } from "./i18n.js";
import { appendLog } from "./app-log.js";
import { askForDialog } from "./dialog-requests.js";
import { closeProfileInspector } from "./profile-inspector.js";
import { unreadSourceReason } from "./native-profile-menu.js";

// The fields of a dialog whose text is kept in the dialog as it is typed, by
// the kind of the dialog, and the key that keeps each.
const TYPED_FIELDS = new Map([
  ["copy", [["[data-glass-copy-name]", "name"]]],
  ["settings", [["[data-glass-settings-name]", "name"], ["[data-glass-settings-url]", "url"]]],
]);

export function createProfileDialogs({
  renderPage, renderGlassOverlays, closeGlassDialog, loadProfilesSnapshot, invokeProfileChange, saveProfileSource,
}) {
  /// A refused deletion keeps its dialog open and is reported in the log.
  async function confirmProfileDeletion(dialog, id) {
    const profile = state.profiles.find((item) => item.id === id)
      ?? state.invalidProfiles.find((item) => item.id === id);
    try {
      const deleted = await invoke("delete_profile", { id });
      if (state.profileInspector?.id === id) closeProfileInspector();
      await loadProfilesSnapshot();
      closeGlassDialog(dialog);
      appendLog(
        deleted ? "warning" : "info",
        "profile",
        deleted ? t("Profile deleted: {value1}", { value1: profile?.name ?? id }) : t("Profile already missing: {id}", { id: id }),
      );
    } catch (error) {
      appendLog("error", "profile", t("Delete failed: {error}", { error: errorText(error) }));
      // A deletion that cleared the selection may still have failed to remove
      // the profile; the list is re-read rather than assumed unchanged.
      await loadProfilesSnapshot();
    }
    renderPage();
  }

  /// The invalid subscription workaround imports its URL again. The URL is read
  /// on request and shown in a dialog whose Copy button writes the clipboard
  /// within its own click; it never reaches the list or the log. The dialog
  /// is asked for before the read and opens only while it is the one that
  /// was asked for last: a URL that is overtaken is shown nowhere.
  async function showInvalidProfileSource(id) {
    const profile = state.invalidProfiles.find((item) => item.id === id);
    if (!profile) throw new Error(t("profile not found: {id}", { id: id }));
    const latest = askForDialog(state);
    const url = await invoke("read_profile_source_url", { id });
    if (typeof url !== "string") throw new Error(t("{name} has no subscription URL", { name: profile.name }));
    if (!latest()) return;
    state.glassDialog = { kind: "invalid-profile-source", id, payload: url };
    renderGlassOverlays();
  }

  function prompt(dialog, profile) {
    if (profile && dialog.kind === "delete") {
      return {
        title: t("Delete profile"),
        message: t("Delete “{name}”? This removes the managed profile from the repository.", { name: profile.name }),
        buttons: [
          { id: "cancel", title: t("No"), role: "cancel" },
          { id: "confirm", title: t("Yes"), role: "destructive", activate: () => confirmProfileDeletion(dialog, profile.id) },
        ],
      };
    }
    if (profile && dialog.kind === "delete-invalid") {
      return {
        title: t("Delete profile"),
        message: profile.selected
          ? t("Delete “{name}”? It is selected but fails validation; afterwards no profile is selected.", { name: profile.name })
          : t("Delete “{name}”? It fails validation and cannot be used.", { name: profile.name }),
        buttons: [
          { id: "cancel", title: t("No"), role: "cancel" },
          { id: "confirm", title: t("Yes"), role: "destructive", activate: () => confirmProfileDeletion(dialog, profile.id) },
        ],
      };
    }
    return null;
  }

  function renderCopyDialog(dialog, profile) {
    return (`
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${escapeHtml(t("Copy profile"))}">
          <h3>${escapeHtml(t("Copy profile"))}</h3>
          <label>${escapeHtml(t("Name"))}<input data-glass-copy-name ${dialog.copying ? "disabled " : ""}value="${escapeHtml(dialog.name ?? t("{name} copy", { name: profile.name }))}" /></label>
          <div class="glass-dialog-actions">
            <button type="button" class="glass-btn ghost" data-glass-dismiss>${escapeHtml(t("Cancel"))}</button>
            <button type="button" class="glass-btn" data-glass-copy-confirm="${escapeHtml(profile.id)}"${dialog.copying ? " disabled" : ""}>${escapeHtml(t("Copy"))}</button>
          </div>
        </div>
      `);
  }

  /// The dialog saves both fields back. A URL not known yet is never drawn as
  /// an empty field, whose saving would remove the subscription URL: Save
  /// waits for it.
  function renderSettingsDialog(dialog, profile) {
    const url = dialog.url ?? profile.sourceUrl;
    const unread = url === undefined ? escapeHtml(unreadSourceReason(profile, t)) : null;
    return (`
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${escapeHtml(t("Edit profile information"))}"${dialog.saving ? ' aria-busy="true"' : ""}>
          <h3>${escapeHtml(t("Edit profile information"))}</h3>
          <label>${escapeHtml(t("Name"))}<input data-glass-settings-name value="${escapeHtml(dialog.name ?? profile.name)}"${dialog.saving ? " disabled" : ""} /></label>
          <label>URL<input data-glass-settings-url value="${escapeHtml(url ?? "")}" placeholder="https://..."${dialog.saving || unread ? " disabled" : ""} /></label>
          ${unread ? `<p class="glass-dialog-copy" role="status">${unread}</p>` : ""}
          <div class="glass-dialog-actions">
            <button type="button" class="glass-btn ghost" data-glass-dismiss>${escapeHtml(t("Cancel"))}</button>
            <button type="button" class="glass-btn" data-glass-settings-confirm="${escapeHtml(profile.id)}"${dialog.saving || unread ? " disabled" : ""}${unread ? ` title="${unread}"` : ""}>${escapeHtml(t("Save"))}</button>
          </div>
        </div>
      `);
  }

  function renderDeleteDialog(profile, prompt) {
    const [cancel, confirm] = prompt.buttons;
    return (`
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${escapeHtml(t("Delete profile"))}">
          <h3>${escapeHtml(prompt.title)}</h3>
          <p class="glass-dialog-copy">${escapeHtml(prompt.message)}</p>
          <div class="glass-dialog-actions">
            <button type="button" class="glass-btn ghost" data-glass-dismiss>${escapeHtml(cancel.title)}</button>
            <button type="button" class="glass-btn danger" data-glass-delete-confirm="${escapeHtml(profile.id)}">${escapeHtml(confirm.title)}</button>
          </div>
        </div>
      `);
  }

  function renderInvalidSourceDialog(dialog, profile) {
    return (`
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${escapeHtml(t("Subscription URL"))}">
          <h3>${escapeHtml(t("Subscription URL"))}</h3>
          <p class="glass-dialog-copy">${escapeHtml(t("Import this URL again to replace “{name}”, then delete the invalid profile.", { name: profile.name }))}</p>
          <pre class="glass-code">${escapeHtml(dialog.payload ?? "")}</pre>
          <div class="glass-dialog-actions">
            <button type="button" class="glass-btn ghost" data-glass-dismiss>${escapeHtml(t("Close"))}</button>
            <button type="button" class="glass-btn" data-glass-copy-text>${escapeHtml(t("Copy"))}</button>
          </div>
        </div>
      `);
  }

  function render(dialog, profile, prompt) {
    if (!profile) return "";
    switch (dialog.kind) {
      case "copy": return renderCopyDialog(dialog, profile);
      case "settings": return renderSettingsDialog(dialog, profile);
      case "delete":
      case "delete-invalid": return renderDeleteDialog(profile, prompt);
      case "invalid-profile-source": return renderInvalidSourceDialog(dialog, profile);
      default: throw new TypeError(`profile dialog ${dialog.kind} is unknown`);
    }
  }

  function bind() {
    // What is typed is kept in the dialog: the page draws it again from its
    // state, as every render of the page does while it is open.
    const typedIn = state.glassDialog;
    for (const [selector, key] of TYPED_FIELDS.get(typedIn?.kind) ?? []) {
      document.querySelectorAll(selector).forEach((field) => {
        field.addEventListener("input", () => { typedIn[key] = field.value; });
      });
    }
    document.querySelectorAll("[data-glass-copy-confirm]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        const id = event.currentTarget.dataset.glassCopyConfirm;
        const dialog = typedIn;
        if (dialog?.kind !== "copy" || dialog.id !== id || state.glassDialog !== dialog || dialog.copying) return;
        const name = document.querySelector("[data-glass-copy-name]")?.value?.trim();
        if (!name) return;
        dialog.copyId ??= crypto.randomUUID();
        dialog.name = name;
        dialog.copying = true;
        renderGlassOverlays();
        try {
          const result = await invokeProfileChange("copy_profile", { id, copyId: dialog.copyId, name });
          closeGlassDialog(dialog);
          appendLog("info", "profile", t("Copied profile to {name}; select it to make it active", { name: result.name }));
        } catch (error) {
          dialog.copying = false;
          appendLog("error", "profile", t("Copy failed: {error}", { error: errorText(error) }));
        }
        renderPage();
      });
    });

    document.querySelectorAll("[data-glass-settings-confirm]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        const id = event.currentTarget.dataset.glassSettingsConfirm;
        const dialog = typedIn;
        if (dialog?.kind !== "settings" || dialog.id !== id || state.glassDialog !== dialog || dialog.saving) return;
        const nameField = document.querySelector("[data-glass-settings-name]");
        const urlField = document.querySelector("[data-glass-settings-url]");
        if (!nameField || !urlField || urlField.disabled) return;
        const name = nameField.value.trim();
        const url = urlField.value.trim();
        Object.assign(dialog, { name, url, saving: true });
        renderGlassOverlays();
        try {
          await saveProfileSource(id, () => invoke("update_profile_info", { id, name, url }));
          const inspector = state.profileInspector;
          if (inspector?.id === id && inspector.mode === "edit") {
            Object.assign(inspector.profile, { name, source_url: url || null });
            const stored = await invoke("read_profile_text", { id }).catch(() => null);
            if (stored?.id === id && state.profileInspector === inspector) {
              Object.assign(inspector.profile, { name: stored.name, source_url: stored.source_url });
            }
          }
          await loadProfilesSnapshot();
          closeGlassDialog(dialog);
          appendLog("info", "profile", t("Profile settings saved: {name}", { name: name }));
        } catch (error) {
          dialog.saving = false;
          appendLog("error", "profile", t("Settings failed: {error}", { error: errorText(error) }));
        }
        renderPage();
      });
    });

    document.querySelectorAll("[data-glass-delete-confirm]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        event.preventDefault();
        event.stopPropagation();
        await confirmProfileDeletion(state.glassDialog, event.currentTarget.dataset.glassDeleteConfirm);
      });
    });
  }

  return {
    showInvalidProfileSource,
    dialogs: { kinds: ["copy", "settings", "delete", "delete-invalid", "invalid-profile-source"], prompt, render, bind },
  };
}
