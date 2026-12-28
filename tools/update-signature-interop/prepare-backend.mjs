// q-periapt-backends 0.2.1 pins fips204 to exactly 0.5.0. Prepare the
// registry source for the interoperability tests with only that pin updated.
// Remove this step when a published backend accepts the patched dependency.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const name = "q-periapt-backends-0.2.1";
const archiveHash = "a068798e924615617c97621857fcdfe1f59fca2f12310cac489040f72fa5840e";
const patchedVersion = "0.5.2";
const treeHash = "0d90189ac1ef1adabd6d7feb87c7a01961277c631a50c51834e8ef7ccb289f90";
const target = fileURLToPath(new URL("../../target", import.meta.url));
// Keep earlier reviewed copies separate. A changed copy still fails closed.
export const backend = join(target, name + "-fips204-" + patchedVersion);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function verifyBackend(root) {
  const files = [];
  function visit(path, relative) {
    const stat = lstatSync(path);
    if (stat.isDirectory()) {
      for (const entry of readdirSync(path)) {
        visit(join(path, entry), relative ? relative + "/" + entry : entry);
      }
    } else if (stat.isFile() && stat.nlink === 1) {
      files.push(relative);
    } else {
      throw new Error("Unexpected file type in the Q-Periapt source tree");
    }
  }
  visit(root, "");
  const digest = createHash("sha256");
  for (const file of files.sort()) {
    digest.update(sha256(readFileSync(join(root, file))) + "  " + file + "\n");
  }
  if (digest.digest("hex") !== treeHash) throw new Error("Q-Periapt source tree mismatch");
}

export function unpackBackend(archive, scratch) {
  if (sha256(archive) !== archiveHash) throw new Error("Q-Periapt registry archive mismatch");
  execFileSync("tar", ["-xzf", "-", "-C", scratch], { input: archive, timeout: 30000 });
  const directory = join(scratch, name);
  const manifest = join(directory, "Cargo.toml");
  const original = readFileSync(manifest, "utf8");
  const pin = '[dependencies.fips204]\nversion = "=0.5.0"';
  if (original.split(pin).length !== 2) throw new Error("Unexpected Q-Periapt fips204 pin");
  writeFileSync(manifest, original.replace(pin, pin.replace("0.5.0", patchedVersion)));
  verifyBackend(directory);
  return directory;
}

function prepare() {
  mkdirSync(target, { recursive: true });
  if (!lstatSync(target).isDirectory()) throw new Error("Invalid target directory");
  if (lstatSync(backend, { throwIfNoEntry: false })) {
    verifyBackend(backend);
    return;
  }
  const archive = execFileSync("curl", [
    "-q", "--fail", "--silent", "--show-error", "--max-time", "90",
    "https://static.crates.io/crates/q-periapt-backends/" + name + ".crate",
  ], { maxBuffer: 5 * 1024 * 1024, timeout: 95000 });
  const scratch = mkdtempSync(join(target, "signature-interop-"));
  try {
    renameSync(unpackBackend(archive, scratch), backend);
  } finally {
    rmSync(scratch, { recursive: true });
  }
}

if (import.meta.main) prepare();
