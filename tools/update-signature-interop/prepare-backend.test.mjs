import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { backend, unpackBackend, verifyBackend } from "./prepare-backend.mjs";

test("refuse a changed archive before running the extractor", () => {
  assert.throws(() => unpackBackend(Buffer.from("truncated")), /registry archive mismatch/u);
});

test("the reviewed backend uses the patched pin and refuses changed or extra files", (t) => {
  const scratch = mkdtempSync(join(tmpdir(), "cfw-interop-test-"));
  t.after(() => rmSync(scratch, { recursive: true }));
  const copy = join(scratch, "backend");
  cpSync(backend, copy, { recursive: true });
  verifyBackend(copy);
  const manifest = join(copy, "Cargo.toml");
  const pinned = readFileSync(manifest, "utf8");
  assert.match(pinned, /\[dependencies\.fips204\]\nversion = "=0\.5\.2"/u);
  for (const previous of ["=0.5.0", "=0.5.1"]) {
    writeFileSync(manifest, pinned.replace("=0.5.2", previous));
    assert.throws(() => verifyBackend(copy), /source tree mismatch/u);
  }
  writeFileSync(manifest, pinned);
  writeFileSync(join(copy, "build.rs"), "fn main() {}\n");
  assert.throws(() => verifyBackend(copy), /source tree mismatch/u);
});
