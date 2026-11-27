// patcher.test.mjs — the patcher may only edit allowlisted files.
// It refuses when package.json is not editable, refuses unknown packages,
// and bumps the version (preserving the range prefix) when allowed.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_POLICY } from "../dist/policy.js";
import { applyPatch } from "../dist/patcher.js";

function policyWith(overrides) {
  const p = structuredClone(DEFAULT_POLICY);
  Object.assign(p.patcher, overrides.patcher ?? {});
  Object.assign(p.caps, overrides.caps ?? {});
  return p;
}

function makeRepo(pkgJson) {
  const dir = mkdtempSync(join(tmpdir(), "vulnpatch-patch-test-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify(pkgJson, null, 2) + "\n");
  return dir;
}

describe("applyPatch — file allowlist", () => {
  it("refuses when package.json is not in allowed_files", async () => {
    const dir = makeRepo({ dependencies: { minimist: "1.2.5" } });
    try {
      const p = policyWith({ patcher: { allowed_files: ["package-lock.json"], allow_lockfile_regen: false } });
      const r = await applyPatch(dir, "minimist", "1.2.6", p);
      assert.equal(r.ok, false);
      assert.match(r.error, /forbids editing package\.json/);
      // package.json untouched
      assert.match(readFileSync(join(dir, "package.json"), "utf8"), /"minimist": "1\.2\.5"/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses when the package is not in dependencies", async () => {
    const dir = makeRepo({ dependencies: { lodash: "4.17.21" } });
    try {
      const p = policyWith({ patcher: { allowed_files: ["package.json", "package-lock.json"], allow_lockfile_regen: false } });
      const r = await applyPatch(dir, "minimist", "1.2.6", p);
      assert.equal(r.ok, false);
      assert.match(r.error, /not in dependencies/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bumps the version, preserves ^ prefix, changes only package.json", async () => {
    const dir = makeRepo({ dependencies: { minimist: "^1.2.5" } });
    try {
      const p = policyWith({ patcher: { allowed_files: ["package.json", "package-lock.json"], allow_lockfile_regen: false } });
      const r = await applyPatch(dir, "minimist", "1.2.6", p);
      assert.equal(r.ok, true);
      assert.equal(r.from, "^1.2.5");
      assert.equal(r.to, "1.2.6");
      assert.deepEqual(r.filesChanged, ["package.json"]);
      assert.equal(r.lockfileOk, false); // regen disabled in this test policy
      const after = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
      assert.equal(after.dependencies.minimist, "^1.2.6");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces the max-files-changed cap", async () => {
    const dir = makeRepo({ dependencies: { minimist: "1.2.5" } });
    try {
      // Cap of 0 files: even the single package.json edit exceeds it.
      const p = policyWith({
        patcher: { allowed_files: ["package.json", "package-lock.json"], allow_lockfile_regen: false },
        caps: { max_files_changed: 0 },
      });
      const r = await applyPatch(dir, "minimist", "1.2.6", p);
      assert.equal(r.ok, false);
      assert.match(r.error, /too many files changed/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
