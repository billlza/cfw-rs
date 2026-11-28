// Opens a profile in the inspector, in the order the inspectors were asked
// for, shows it again after a save or an update pressed there, and focuses
// a section of its editor.
import { state } from "./state.js";
import { errorText } from "./text-format.js";
import { invoke } from "./ipc.js";
import { t } from "./i18n.js";
import { appendLog } from "./app-log.js";

/// How many inspectors were asked for. An inspector opens as the reads of
/// what it shows end. By then another may have been asked for: only the one
/// asked for last opens, and one that is overtaken opens nothing, also when
/// the later one fails. A save or an update asks for none: it shows what it
/// stored in the inspector it was pressed in, while that one is open.
let requests = 0;

/// Opens profile `id` in the inspector, in `mode`, once its reads end and
/// while it is the inspector asked for last. Answers whether it opened.
export async function openProfileInspector(id, mode, focusKey = null) {
  const asked = ++requests;
  const profile = await invoke("read_profile_text", { id });
  const inspector = { id, mode, profile, focusKey };
  if (mode === "qrcode") {
    try {
      inspector.svg = await invoke("profile_qrcode_svg", { id });
    } catch (error) {
      inspector.error = errorText(error);
      appendLog("error", "profile", t("Could not render the profile QR code: {error}", { error: inspector.error }));
    }
  }
  if (asked !== requests) return false;
  state.profileInspector = inspector;
  return true;
}

/// Shows profile `id` as it is stored now in the editor of `inspector`,
/// after a save or an update pressed there, while `inspector` is open. It
/// is changed in place, so the editor drawn for it goes on keeping what is
/// typed there; whether that stays is for the caller to say. Answers
/// whether `inspector` is still open.
export async function refreshProfileInspector(inspector, id) {
  if (state.profileInspector !== inspector) return false;
  const profile = await invoke("read_profile_text", { id });
  if (state.profileInspector !== inspector) return false;
  Object.assign(inspector, { mode: "edit", profile });
  return true;
}

export function focusProfileEditorSection(key) {
  if (!key) return;
  const editor = document.querySelector("[data-profile-editor]");
  if (!(editor instanceof HTMLTextAreaElement)) return;
  const body = editor.value;
  const match = body.match(new RegExp(`"${key}"\\s*:`, "m"));
  if (!match || match.index == null) return;
  const start = match.index;
  editor.focus();
  editor.setSelectionRange(start, start + match[0].length);
  const before = body.slice(0, start);
  const line = before.split("\n").length - 1;
  const lineHeight = Number.parseFloat(getComputedStyle(editor).lineHeight) || 18;
  editor.scrollTop = Math.max(0, line * lineHeight - 40);
}
