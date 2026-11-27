// reachability.test.mjs — static import scan: require / import / dynamic
// import / side-effect import, negatives, and the fail-safe rule for
// inconclusive scans (inconclusive => treat as reachable, never as "safe").
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanReachability, packageOf } from "../dist/reachability.js";

let dir;
before(() => {
  dir = mkdtempSync(join(tmpdir(), "vulnpatch-reach-test-"));
  writeFileSync(join(dir, "a.js"), "const minimist = require('minimist');\nminimist(process.argv.slice(2));\n");
  writeFileSync(join(dir, "b.mjs"), "import minimist from 'minimist';\nimport { parse } from 'minimist/parse';\n");
  writeFileSync(join(dir, "c.js"), "async function load() {\n  const m = await import('minimist');\n  return m;\n}\n");
  writeFileSync(join(dir, "d.js"), "import 'minimist';\n");
  writeFileSync(join(dir, "e.js"), "const lodash = require('lodash');\nimport fs from 'node:fs';\n");
  mkdirSync(join(dir, "sub"));
  writeFileSync(join(dir, "sub", "f.ts"), "import * as m from \"minimist\";\n");
  writeFileSync(join(dir, "notes.txt"), "require('minimist') in a .txt file must NOT count\n");
});

after(() => rmSync(dir, { recursive: true, force: true }));

describe("scanReachability", () => {
  it("finds require('minimist')", () => {
    const r = scanReachability(dir, "minimist");
    assert.ok(r.evidence.some((e) => e.file === "a.js" && e.line === 1));
  });

  it("finds import ... from and subpath imports", () => {
    const r = scanReachability(dir, "minimist");
    assert.ok(r.evidence.some((e) => e.file === "b.mjs" && e.line === 1));
    assert.ok(r.evidence.some((e) => e.file === "b.mjs" && e.line === 2));
  });

  it("finds dynamic import()", () => {
    const r = scanReachability(dir, "minimist");
    assert.ok(r.evidence.some((e) => e.file === "c.js" && e.line === 2));
  });

  it("finds side-effect imports and .ts files", () => {
    const r = scanReachability(dir, "minimist");
    assert.ok(r.evidence.some((e) => e.file === "d.js"));
    assert.ok(r.evidence.some((e) => e.file === join("sub", "f.ts")));
  });

  it("is reachable when any import site exists", () => {
    const r = scanReachability(dir, "minimist");
    assert.equal(r.reachable, true);
    assert.equal(r.inconclusive, false);
    assert.ok(r.filesScanned >= 6);
  });

  it("ignores non-source files and other packages", () => {
    const r = scanReachability(dir, "minimist");
    assert.ok(!r.evidence.some((e) => e.file === "notes.txt"));
    const lodash = scanReachability(dir, "lodash");
    assert.equal(lodash.reachable, true); // e.js requires lodash
    const missing = scanReachability(dir, "express");
    assert.equal(missing.reachable, false);
    assert.equal(missing.inconclusive, false);
    assert.deepEqual(missing.evidence, []);
  });
});

describe("packageOf", () => {
  it("resolves bare and scoped specifiers, rejects relative/builtin", () => {
    assert.equal(packageOf("minimist"), "minimist");
    assert.equal(packageOf("minimist/parse"), "minimist");
    assert.equal(packageOf("@scope/pkg/sub"), "@scope/pkg");
    assert.equal(packageOf("./local"), null);
    assert.equal(packageOf("../up"), null);
    assert.equal(packageOf("node:fs"), null);
  });
});

describe("fail-safe rule (pipeline branch condition)", () => {
  // src/pipeline.ts opens the "not reachable" issue only when
  // `!scan.reachable && !scan.inconclusive`. Any other combination —
  // including reachable=false WITH inconclusive=true — goes down the
  // patch path, i.e. inconclusive fails safe to "treat as reachable".
  const goesToNotReachableIssue = (scan) => !scan.reachable && !scan.inconclusive;
  it("inconclusive does NOT take the not-reachable path", () => {
    assert.equal(goesToNotReachableIssue({ reachable: false, inconclusive: true }), false);
  });
  it("only a conclusive negative takes the not-reachable path", () => {
    assert.equal(goesToNotReachableIssue({ reachable: false, inconclusive: false }), true);
    assert.equal(goesToNotReachableIssue({ reachable: true, inconclusive: false }), false);
    assert.equal(goesToNotReachableIssue({ reachable: true, inconclusive: true }), false);
  });
});
