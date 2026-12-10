// Saved settings that this version cannot read. The host lists each settings
// file of the app's own whose read fails, and why. General and Settings say
// so, and the controls of that file stay held, as a failed read holds them.
// A file whose contents cannot be read is replaced with its defaults only
// once the user confirms it: the host keeps the file in its folder under a
// new name and saves the defaults in its place. One whose read is refused
// for anything else, such as a second link of the file or a busy lock, is
// not replaced here.
import { state } from "./state.js";
import { invoke } from "./ipc.js";
import { t } from "./i18n.js";
import { appendLog } from "./app-log.js";
import { errorText, escapeHtml, redactDiagnosticText } from "./text-format.js";

/// The settings files, under the names the host lists them by, with the name
/// the page shows and what a replacement changes.
const SETTINGS_FILES = Object.freeze({
  preferences: Object.freeze({
    name: () => t("Preferences"),
    replacement: () => t("Appearance, language, silent start, window bounds and update checks return to their defaults. Start at Login keeps the registration that the system reports."),
  }),
  network: Object.freeze({
    name: () => t("Network settings"),
    replacement: () => t("The saved network settings return to their defaults, and the core can start again. Settings already in use stay in use until the defaults are applied."),
  }),
  automation: Object.freeze({
    name: () => t("Shortcuts & network rules"),
    replacement: () => t("Global shortcuts and network rules are cleared."),
  }),
  subscription_updates: Object.freeze({
    name: () => t("Automatic subscription updates"),
    replacement: () => t("Automatic subscription updates are turned off."),
  }),
});

const malformedReport = () => new TypeError("unreadable settings report is malformed");

/// The files that cannot be read, as the host lists them. A list of any other
/// shape is refused whole.
export function unreadableSettingsFrom(report) {
  if (!Array.isArray(report)) throw malformedReport();
  const files = report.map((entry) => {
    if (!Object.hasOwn(SETTINGS_FILES, entry?.file) || typeof entry.reason !== "string" || entry.reason === ""
      || typeof entry.replaceable !== "boolean") {
      throw malformedReport();
    }
    return { file: entry.file, reason: redactDiagnosticText(entry.reason), replaceable: entry.replaceable };
  });
  if (new Set(files.map(({ file }) => file)).size !== files.length) throw malformedReport();
  return files;
}

/// The name that the host kept the file of `file` under, beside its defaults.
function keptAsFrom(answer, file) {
  if (answer?.file !== file || typeof answer.kept_as !== "string" || answer.kept_as === "") {
    throw new TypeError("settings replacement answer is malformed");
  }
  return answer.kept_as;
}

/// Whether the page lists `file` as one that can be replaced.
function replaceable(file) {
  return state.unreadableSettings.files.some((entry) => entry.file === file && entry.replaceable);
}

/// A notice of the rows of General, as wide as the row: it has no value to
/// show beside it.
function noticeMarkup(title, body) {
  return `
    <div class="cfw-row cfw-row-notice cfw-row-notice-action" role="alert">
      <div class="cfw-row-left">
        <strong>${escapeHtml(title)}</strong>
        ${body}
      </div>
    </div>
  `;
}

/// What General and Settings show while saved settings cannot be read, or
/// while it is not known whether they can, as their check failed. Nothing is
/// shown while every file can be read.
export function renderUnreadableSettingsNotice() {
  const { files, error } = state.unreadableSettings;
  if (error != null) {
    return noticeMarkup(t("Saved settings could not be checked"), `<span>${escapeHtml(error)}</span>`);
  }
  if (files.length === 0) return "";
  const rows = files.map(({ file, reason, replaceable: offered }) => `
        <li>
          <strong>${escapeHtml(SETTINGS_FILES[file].name())}</strong>
          <small>${escapeHtml(reason)}</small>
          ${offered
            ? `<button type="button" class="cfw-text-button" data-replace-unreadable-settings="${escapeHtml(file)}">${escapeHtml(t("Replace…"))}</button>`
            : `<span>${escapeHtml(t("Not replaced here: the read was refused for something other than what the file holds, such as its owner, permissions or links. The reason above says which."))}</span>`}
        </li>`).join("");
  return noticeMarkup(t("Saved settings cannot be read"), `
        <span>${escapeHtml(t("This version of the app cannot read the files below, so their settings cannot be changed. A replacement keeps the file in its folder under a new name and saves the defaults in its place."))}</span>
        <ul class="cfw-unreadable-settings">${rows}</ul>`);
}

/// `reload` reads the settings of each file again once a replacement of it
/// was asked for, and reports a failure of that read where it shows them.
export function createUnreadableSettings({ renderPage, renderGlassOverlays, closeGlassDialog, reload }) {
  for (const file of Object.keys(SETTINGS_FILES)) {
    if (typeof reload[file] !== "function") throw new TypeError(`unreadable settings ${file} have no reload`);
  }

  // The reads of the list are numbered as they are asked, and the page takes
  // the answer to the last one. A replacement asks for it again, so an
  // earlier answer that came after it would list the file it replaced.
  let reads = 0;

  /// Reads which settings files cannot be read. A read that fails is shown as
  /// such, never as a list with nothing in it.
  async function load() {
    // The migration handoff window offers none of these settings, so it
    // does not list them either.
    if (state.migrationHandoff) return;
    const read = ++reads;
    try {
      const files = unreadableSettingsFrom(await invoke("read_unreadable_settings"));
      if (read !== reads) return;
      state.unreadableSettings = { files, error: null };
    } catch (error) {
      if (read !== reads) return;
      state.unreadableSettings = { files: [], error: errorText(error) };
      appendLog("error", "settings", t("Saved settings could not be checked: {error}", { error: state.unreadableSettings.error }));
    }
  }

  /// The read a caller does not wait for: what it finds is rendered when it
  /// arrives.
  async function loadAndRender() {
    await load();
    renderPage();
  }

  function openReplacement(file) {
    const entry = state.unreadableSettings.files.find((listed) => listed.file === file);
    if (entry === undefined || !entry.replaceable) return;
    state.glassDialog = { kind: "replace-unreadable-settings", file, reason: entry.reason };
    renderGlassOverlays();
  }

  /// Replaces the file of `dialog` with its defaults. Its settings and the
  /// list are read again also when the host refused, as the file may have
  /// been repaired or replaced meanwhile. The dialog stays open while its
  /// file can still be replaced, as a refused reset keeps its dialog.
  async function confirmReplacement(dialog) {
    if (dialog.replacing) return;
    dialog.replacing = true;
    dialog.failure = null;
    const settings = SETTINGS_FILES[dialog.file].name();
    try {
      const keptAs = keptAsFrom(await invoke("replace_unreadable_settings", { file: dialog.file }), dialog.file);
      appendLog("warning", "settings", t("{settings} were replaced with their defaults. The file that could not be read is kept beside them as {name}.", { settings, name: keptAs }));
    } catch (error) {
      dialog.failure = t("Replacing {settings} failed: {error}", { settings, error: errorText(error) });
      appendLog("error", "settings", dialog.failure);
    }
    try {
      await Promise.all([reload[dialog.file](), load()]);
    } finally {
      dialog.replacing = false;
    }
    if (!replaceable(dialog.file)) closeGlassDialog(dialog);
    renderPage();
  }

  function prompt(dialog) {
    const { name, replacement } = SETTINGS_FILES[dialog.file];
    const settings = name();
    return {
      title: t("Replace {settings}?", { settings }),
      message: [
        t("{settings} cannot be read: {reason}", { settings, reason: dialog.reason }),
        t("Replace them with their defaults? {replacement} The file that cannot be read is kept in its folder under a new name.", { replacement: replacement() }),
        dialog.failure,
      ].filter(Boolean).join("\n\n"),
      buttons: [
        { id: "cancel", title: t("Cancel"), role: "cancel" },
        { id: "confirm", title: t("Replace"), role: "destructive", activate: () => confirmReplacement(dialog) },
      ],
    };
  }

  function render(dialog, profile, shown) {
    const [cancel, confirm] = shown.buttons;
    const paragraphs = shown.message.split("\n\n")
      .map((paragraph) => `<p class="glass-dialog-copy">${escapeHtml(paragraph)}</p>`).join("");
    return (`
        <div class="glass-dialog-backdrop" data-glass-dismiss></div>
        <div class="glass-dialog" role="dialog" aria-label="${escapeHtml(shown.title)}">
          <h3>${escapeHtml(shown.title)}</h3>
          ${paragraphs}
          <div class="glass-dialog-actions">
            <button type="button" class="glass-btn ghost" data-glass-dismiss>${escapeHtml(cancel.title)}</button>
            <button type="button" class="glass-btn danger" data-glass-replace-unreadable-confirm>${escapeHtml(confirm.title)}</button>
          </div>
        </div>
      `);
  }

  function bind() {
    document.querySelectorAll("[data-glass-replace-unreadable-confirm]").forEach((button) => {
      button.addEventListener("click", async (event) => {
        event.preventDefault();
        event.stopPropagation();
        await confirmReplacement(state.glassDialog);
      });
    });
  }

  function bindPage() {
    document.querySelectorAll("[data-replace-unreadable-settings]").forEach((button) => {
      button.addEventListener("click", (event) => {
        event.preventDefault();
        openReplacement(event.currentTarget.dataset.replaceUnreadableSettings);
      });
    });
  }

  return {
    load, loadAndRender, bindPage,
    dialogs: { kinds: ["replace-unreadable-settings"], prompt, render, bind },
  };
}
