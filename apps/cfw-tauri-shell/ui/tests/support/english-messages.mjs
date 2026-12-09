import test from "node:test";
import { getLocale, setLocale } from "../../src/i18n.js";

// These cases assert the English strings a user sees. Restore the system or
// test-selected language even when an asynchronous assertion fails.
export function testInEnglish(name, run) {
  return test(name, async (context) => {
    const previous = getLocale();
    setLocale("en");
    try {
      await run(context);
    } finally {
      setLocale(previous);
    }
  });
}
