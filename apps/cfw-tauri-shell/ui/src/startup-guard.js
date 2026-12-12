import { t, setLocale, resolveLocale } from "./i18n.js";
// The startup guard: it watches the dashboard bundle load and, when the
// bundle fails or does not finish in time, shows a recovery panel and
// reports a closed diagnostic code to the host.

export function startStartupGuard() {
  setLocale(resolveLocale());
  function localizeStartup() {
    document.querySelectorAll("[data-i18n]").forEach((element) => { element.textContent = t(element.dataset.i18n); });
    const screen = document.querySelector(".startup-screen");
    screen?.setAttribute("aria-label", t("Starting dashboard"));
  }
  localizeStartup();
  const deadlineMs = 15000;
  let finished = false;
  let failed = false;
  let failureCode = null;
  let diagnosticsUnavailable = false;
  let latestReport = 0;
  let actionFailed = false;
  let timer;

  function invoke(command, args) {
    const bridge = window.__TAURI_INTERNALS__;
    if (!bridge || typeof bridge.invoke !== "function") {
      return Promise.reject(new Error("Native dashboard bridge is unavailable"));
    }
    return bridge.invoke(command, args);
  }

  function diagnosticStatus() {
    return diagnosticsUnavailable
      ? t("The diagnostic event could not be saved. Use the application menu to open available logs.")
      : t("Diagnostic events are kept locally. You can also open them from the application menu.");
  }

  function report(code) {
    // Only a closed event code crosses this boundary: no JS error text, URLs,
    // credentials, profile content or DOM snapshots are written to diagnostics.
    const sequence = ++latestReport;
    function update(unavailable) {
      if (sequence !== latestReport) return;
      diagnosticsUnavailable = unavailable;
      const note = document.getElementById("startup-diagnostic-status");
      if (note && !actionFailed) note.textContent = diagnosticStatus();
    }
    return invoke("report_dashboard_startup", { code }).then(() => update(false), () => update(true));
  }

  function showFailure() {
    if (document.getElementById("startup-recovery")) return;
    const panel = document.createElement("section");
    panel.id = "startup-recovery";
    panel.className = "startup-recovery";
    panel.setAttribute("role", "alert");
    const heading = document.createElement("h1");
    heading.textContent = t("The dashboard could not finish starting");
    const detail = document.createElement("p");
    detail.textContent = t("Reload the dashboard to retry. This does not restart the running network core.");
    const code = document.createElement("p");
    code.textContent = t("Diagnostic code: {code}", { code: failureCode });
    const status = document.createElement("p");
    status.id = "startup-diagnostic-status";
    actionFailed = false;
    status.textContent = diagnosticStatus();
    const reload = document.createElement("button");
    reload.type = "button";
    reload.textContent = t("Reload dashboard");
    reload.addEventListener("click", () => {
      // The native command owns migration-session admission as well as the
      // window. A failed command must never fall back to an unchecked reload.
      invoke("reload_dashboard").catch(() => {
        actionFailed = true;
        status.textContent = t("The dashboard could not be reloaded. Reload is unavailable during migration recovery. Open diagnostic logs for details.");
      });
    });
    const logs = document.createElement("button");
    logs.type = "button";
    logs.textContent = t("Open diagnostic logs");
    logs.addEventListener("click", () => {
      invoke("reveal_logs_directory").catch(() => {
        actionFailed = true;
        status.textContent = t("Logs could not be opened. Try Open diagnostic logs from the application menu.");
      });
    });
    panel.append(heading, detail, code, reload, logs, status);
    document.body.appendChild(panel);
  }

  function fail(code) {
    if (finished || failed) return;
    failed = true;
    failureCode = code;
    window.clearTimeout(timer);
    showFailure();
    void report(code);
  }

  const errorListener = (event) => {
    if (event.target?.id === "dashboard-script" || event.error || typeof event.message === "string") {
      fail("script_failed");
    }
  };
  const rejectionListener = () => fail("unhandled_rejection");
  window.addEventListener("error", errorListener, true);
  window.addEventListener("unhandledrejection", rejectionListener);
  timer = window.setTimeout(() => fail("startup_timeout"), deadlineMs);
  window.__CFM_STARTUP__ = Object.freeze({
    setLanguage(value) {
      setLocale(value);
      localizeStartup();
      if (failed && !finished) {
        document.getElementById("startup-recovery")?.remove();
        showFailure();
      }
    },
    ready() {
      if (finished || (failed && failureCode !== "startup_timeout")) return;
      // Slow native preparation may finish after the watchdog. Only the real
      // bootstrap completion can clear this transient failure; script errors
      // and rejected bootstrap operations remain failures.
      if (failed) document.getElementById("startup-recovery")?.remove();
      failed = false;
      finished = true;
      window.clearTimeout(timer);
      window.removeEventListener("error", errorListener, true);
      window.removeEventListener("unhandledrejection", rejectionListener);
      void report("ready");
    },
    fail() { fail("bootstrap_failed"); },
  });
  void report("script_loaded");
}
