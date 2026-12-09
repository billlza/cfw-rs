import { testInEnglish } from "./support/english-messages.mjs";
import assert from "node:assert/strict";
import test from "node:test";

import { delayFailureLabel, latestDelay } from "../src/proxy-delay.js";
import { boundedText, errorText, formatBytes, formatRate, formatRelativeUpdated, formatRuntime, redactDiagnosticText, safeRegex } from "../src/text-format.js";
import { formatGeoipLabel } from "../src/engine-status-model.js";
import { invoke, listen } from "../src/ipc.js";
import { logEntry, normalizeLevel, withLogRow, withLogRows } from "../src/app-log.js";
import { pageById } from "../src/state.js";
import { providerBatchSummary, providerBatchSucceeded } from "../src/provider-results.js";
import { getLocale, setLocale } from "../src/i18n.js";
import { MAX_LOG_ROWS } from "../src/state.js";

test("page lookup accepts declared ids and rejects unknown ids", () => {
  assert.equal(pageById("general").title, "General");
  assert.throws(() => pageById("missing"), /unknown renderer page id: missing/u);
  assert.throws(() => pageById(null), /unknown renderer page id: null/u);
});

test("keeps the 0.3.5 traffic and runtime formats", () => {
  assert.equal(formatRuntime(0), "00 : 00 : 00");
  assert.equal(formatRuntime(3671), "01 : 01 : 11");
  assert.equal(formatRuntime(-5), "00 : 00 : 00");
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(999), "999 B");
  assert.equal(formatBytes(1536), "1.5 KB");
  assert.equal(formatBytes(20 * 1024 * 1024), "20 MB");
  assert.equal(formatRate(0), "0.00 KB/s");
  assert.equal(formatRate(2), "2.0 MB/s");
});

testInEnglish("reports a missing GeoIP database instead of inventing one", () => {
  assert.equal(formatGeoipLabel(null), "Unavailable");
  assert.equal(formatGeoipLabel({ present: false }), "Not present");
  assert.equal(
    formatGeoipLabel({ present: true, file_name: "geoip.metadb", mtime_ms: null }),
    "geoip.metadb",
  );
  assert.match(
    formatGeoipLabel({ present: true, file_name: "geoip.metadb", mtime_ms: Date.UTC(2026, 0, 2, 3, 4) }),
    /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/u,
  );
});

test("normalizes controller log levels and delay history", () => {
  assert.equal(normalizeLevel("WRN"), "warning");
  assert.equal(normalizeLevel("fatal"), "error");
  assert.equal(normalizeLevel("trc"), "debug");
  assert.equal(normalizeLevel(undefined), "info");
  assert.equal(latestDelay([{ delay: 10 }, { delay: 42 }]), 42);
  assert.equal(latestDelay([]), null);
  assert.equal(latestDelay([{ delay: null }]), null);
});

test("summarizes provider batches without hiding failures", () => {
  const result = { requested: 3, succeeded: ["a"], failed: [{ name: "b", error: "boom" }] };
  const previous = getLocale();
  try {
    for (const [locale, expected] of [
      ["en", "Proxy providers: 1/3 succeeded, 1 failed (b: boom)"],
      ["zh-Hans", "Proxy providers：1/3 项成功，1 项失败 (b: boom)"],
      ["zh-Hant", "Proxy providers：1/3 項成功，1 項失敗 (b: boom)"],
      ["ja", "Proxy providers：3 件中 1 件成功、失敗 1 (b: boom)"],
    ]) {
      setLocale(locale);
      assert.equal(providerBatchSummary("Proxy providers", result), expected);
    }
  } finally {
    setLocale(previous);
  }
  assert.equal(providerBatchSucceeded(result), false);
  assert.equal(providerBatchSucceeded({ requested: 1, succeeded: ["a"], failed: [] }), true);
  assert.equal(providerBatchSucceeded({ requested: 2, succeeded: ["a"], failed: [] }), false);
  assert.equal(providerBatchSucceeded({ succeeded: [], failed: [] }), false);
});

testInEnglish("keeps delay probe failure types distinct", () => {
  assert.equal(delayFailureLabel("timeout"), "Timeout");
  assert.equal(delayFailureLabel("not_found"), "Not found");
  assert.equal(delayFailureLabel("transport"), "Network error");
  assert.equal(delayFailureLabel("invalid_response"), "Invalid response");
  assert.equal(delayFailureLabel("unexpected"), "Probe failed");
});

testInEnglish("relative profile timestamps never claim a time they do not have", () => {
  assert.equal(formatRelativeUpdated(0), "unknown");
  assert.equal(formatRelativeUpdated(Number.NaN), "unknown");
  assert.equal(formatRelativeUpdated(Math.floor(Date.now() / 1000) - 120), "2 minutes");
});

test("an invalid filter regex degrades to a substring search", () => {
  assert.equal(safeRegex("")?.source, undefined);
  assert.equal(safeRegex("("), null);
  assert.equal(safeRegex("ab")?.test("XABY"), true);
});

test("redacts GitHub, AWS, and Azure signed URL credentials", () => {
  const secrets = [
    "github-sig",
    "generic-signature",
    "aws-signature",
    "aws-credential",
    "azure-expiry",
    "azure-permission",
    "azure-version",
    "detached-signature",
  ];
  const diagnostic = redactDiagnosticText(
    "https://example.test/archive?sig=github-sig&signature=generic-signature"
      + "&X-Amz-Signature=aws-signature&X-Amz-Credential=aws-credential"
      + "&se=azure-expiry&sp=azure-permission&sv=azure-version"
      + " signature=detached-signature",
  );

  for (const secret of secrets) assert.equal(diagnostic.includes(secret), false);
  assert.equal(diagnostic.match(/\[redacted\]/gu)?.length, secrets.length);
});

testInEnglish("error text is redacted and never empty", () => {
  assert.equal(errorText(new Error("failed: token=abc123")), "failed: token=[redacted]");
  assert.equal(errorText(""), "An unknown error occurred.");
  assert.equal(errorText(undefined), "An unknown error occurred.");
});

test("a bounded text leaves out whole a character that its bound would cut in two", () => {
  // U+1F600 takes two code units, and a bound of three ends between them.
  assert.equal(boundedText("ab\u{1F600}", 3), "ab");
  assert.equal(boundedText("ab\u{1F600}", 4), "ab\u{1F600}");
  assert.equal(boundedText("a\u{1F600}b", 3), "a\u{1F600}");
  assert.equal(boundedText("abc", 2), "ab");
  assert.equal(boundedText("abc", 3), "abc");
});

test("log rows are bounded, levelled and redacted before display", () => {
  const entry = logEntry("WARN", "s".repeat(200), "https://example.test/p?token=abc123", "12:00:00", [
    { key: "k".repeat(200), value: "token=abc123" },
  ]);
  assert.equal(entry.level, "warning");
  assert.equal(entry.source.length, 64);
  assert.equal(entry.message.includes("abc123"), false);
  assert.equal(entry.fields[0].value.includes("abc123"), false);
  assert.equal(logEntry("info", "s", "m".repeat(5000)).message.length, 4096);
  // A character outside the basic plane that a bound would cut in two is left out.
  const wide = "\u{1F600}";
  const cut = logEntry("info", `${"s".repeat(63)}${wide}`, `${"m".repeat(4095)}${wide}`, `${"t".repeat(63)}${wide}`,
    [{ key: `${"k".repeat(63)}${wide}`, value: `${"v".repeat(511)}${wide}` }]);
  assert.deepEqual([cut.source, cut.message, cut.time, cut.fields[0].key, cut.fields[0].value]
    .map((text) => [text.length, text.isWellFormed()]), [[63, true], [4095, true], [63, true], [63, true], [511, true]]);

  let logs = [];
  for (let index = 0; index < MAX_LOG_ROWS + 50; index += 1) {
    logs = withLogRow(logs, logEntry("info", "test", `row-${index}`));
  }
  assert.equal(logs.length, MAX_LOG_ROWS);
  assert.equal(logs[0].message, `row-${MAX_LOG_ROWS + 49}`);

  const streamed = withLogRows(logs, [logEntry("info", "engine", "a"), logEntry("info", "engine", "b")]);
  assert.equal(streamed.length, MAX_LOG_ROWS);
  assert.equal(streamed[0].message, "b");
});

test("routine traffic cannot evict retained errors and each level stays bounded", () => {
  const failure = logEntry("error", "engine", "SOCKS connection timed out", "14:59:09");
  const traffic = Array.from({ length: 1200 }, (_, index) => logEntry("info", "engine", `request-${index}`));
  const warnings = Array.from({ length: 1200 }, (_, index) => logEntry("warning", "engine", `ICMP-${index}`));
  const logs = withLogRows(withLogRows([failure], traffic), warnings);
  assert.equal(logs.filter((line) => line.level === "error").length, 1);
  assert.equal(logs.find((line) => line.level === "error"), failure);
  assert.equal(logs.filter((line) => line.level === "info").length, MAX_LOG_ROWS);
  assert.equal(logs.filter((line) => line.level === "warning").length, MAX_LOG_ROWS);
  assert.equal(logs[0].message, "ICMP-1199");
  const newerErrors = Array.from({ length: MAX_LOG_ROWS + 1 }, (_, index) => logEntry("error", "engine", `failure-${index}`));
  const updated = withLogRows(logs, newerErrors);
  assert.equal(updated.filter((line) => line.level === "error").length, MAX_LOG_ROWS);
  assert.equal(updated.some((line) => line === failure), false);
  assert.ok(updated.length <= MAX_LOG_ROWS * 4);
});

test("live engine entries receive a readable local receipt time", () => {
  assert.match(logEntry("info", "engine", "connection opened", "live").time, /^\d{2}:\d{2}:\d{2}$/);
  assert.equal(logEntry("info", "engine", "connection opened", "14:59:09").time, "14:59:09");
});

test("the bridge refuses a command or event outside its allowlist", async () => {
  await assert.rejects(() => invoke("start_core"), /may invoke/u);
  await assert.rejects(() => listen("cfw://core-status", () => {}), /may subscribe/u);
});
