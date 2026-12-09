// Run the bundled dashboard tests with each supported browser language, also
// in the child Node processes that exercise a fresh frontend bootstrap.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const locales = ["en-US", "zh-CN", "zh-TW", "ja-JP"];

if (import.meta.main) {
  const shell = fileURLToPath(new URL("../apps/cfw-tauri-shell/", import.meta.url));
  const tests = readdirSync(new URL("../apps/cfw-tauri-shell/ui/tests/", import.meta.url))
    .filter((name) => name.endsWith(".test.mjs")).sort().map((name) => `ui/tests/${name}`);
  const options = [process.env.NODE_OPTIONS, `--import=${import.meta.url}`].filter(Boolean).join(" ");
  for (const locale of locales) {
    console.log(`Testing dashboard with browser language ${locale}`);
    const run = spawnSync(process.execPath, ["--test", ...tests], {
      cwd: shell, stdio: "inherit",
      env: { ...process.env, CFW_TEST_BROWSER_LOCALE: locale, NODE_OPTIONS: options },
    });
    if (run.error) throw run.error;
    if (run.status !== 0) throw new Error(`${locale} suite ended with ${run.signal ?? run.status}`);
  }
} else {
  const locale = process.env.CFW_TEST_BROWSER_LOCALE;
  if (!locales.includes(locale)) throw new Error("Missing supported browser locale for UI tests");
  Object.defineProperties(globalThis.navigator, {
    language: { value: locale, configurable: true },
    languages: { value: Object.freeze([locale]), configurable: true },
  });
}
