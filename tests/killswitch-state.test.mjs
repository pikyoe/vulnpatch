// killswitch-state.test.mjs — kill switch (STOP file and env var halt)
// and state caps (runs/day, PRs per CVE, seen CVEs).
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KillSwitch, KillSwitchError } from "../dist/killswitch.js";
import { StateStore } from "../dist/state.js";
import { DEFAULT_POLICY } from "../dist/policy.js";

describe("KillSwitch", () => {
  let dir;
  before(() => { dir = mkdtempSync(join(tmpdir(), "vulnpatch-ks-test-")); });
  after(() => rmSync(dir, { recursive: true, force: true }));

  it("is clear with no STOP file and no env var", () => {
    const ks = new KillSwitch(dir);
    assert.equal(ks.isStopped(), false);
  });

  it("STOP file halts: isStopped true and check() throws KillSwitchError", () => {
    const ks = new KillSwitch(dir);
    ks.engage("test stop");
    assert.equal(existsSync(join(dir, "STOP")), true);
    assert.equal(ks.isStopped(), true);
    assert.throws(() => ks.check("poll"), KillSwitchError);
    assert.throws(() => ks.check("patch"), (e) => e instanceof KillSwitchError && e.message.includes('"patch"'));
    ks.clear();
    assert.equal(existsSync(join(dir, "STOP")), false);
    assert.equal(ks.isStopped(), false);
  });

  it("VULNPATCH_STOP=1 halts without any file", () => {
    const ks = new KillSwitch(dir);
    const prev = process.env.VULNPATCH_STOP;
    process.env.VULNPATCH_STOP = "1";
    try {
      assert.equal(ks.isStopped(), true);
      assert.throws(() => ks.check("verify"), KillSwitchError);
    } finally {
      if (prev === undefined) delete process.env.VULNPATCH_STOP;
      else process.env.VULNPATCH_STOP = prev;
    }
    assert.equal(ks.isStopped(), false);
  });

  it("VULNPATCH_STOP=0 does not halt", () => {
    const ks = new KillSwitch(dir);
    const prev = process.env.VULNPATCH_STOP;
    process.env.VULNPATCH_STOP = "0";
    try {
      assert.equal(ks.isStopped(), false);
    } finally {
      if (prev === undefined) delete process.env.VULNPATCH_STOP;
      else process.env.VULNPATCH_STOP = prev;
    }
  });
});

describe("StateStore caps", () => {
  let dir;
  let store;
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "vulnpatch-state-test-"));
    store = new StateStore(dir);
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  it("runs/day counts up to the policy cap", () => {
    assert.equal(store.runsToday(), 0);
    store.countRun();
    assert.equal(store.runsToday(), 1);
    store.countRun();
    store.countRun();
    assert.equal(store.runsToday(), DEFAULT_POLICY.caps.max_runs_per_day);
    assert.ok(store.runsToday() >= DEFAULT_POLICY.caps.max_runs_per_day, "cap reached");
  });

  it("PRs per CVE count up to the policy cap of 1", () => {
    const cve = "GHSA-xvch-5gv4-984h";
    assert.equal(store.prsFor(cve), 0);
    store.countPr(cve);
    assert.equal(store.prsFor(cve), 1);
    assert.ok(store.prsFor(cve) >= DEFAULT_POLICY.caps.max_prs_per_cve, "cap reached");
    assert.equal(store.prsFor("GHSA-other-0000-0000"), 0);
  });

  it("seen CVEs are remembered per package", () => {
    assert.equal(store.hasSeen("minimist@npm", "GHSA-xvch-5gv4-984h"), false);
    store.markSeen("minimist@npm", "GHSA-xvch-5gv4-984h");
    assert.equal(store.hasSeen("minimist@npm", "GHSA-xvch-5gv4-984h"), true);
    assert.equal(store.hasSeen("lodash@npm", "GHSA-xvch-5gv4-984h"), false);
    // marking twice does not duplicate
    store.markSeen("minimist@npm", "GHSA-xvch-5gv4-984h");
    assert.equal(store.snapshot().seen["minimist@npm"].length, 1);
  });

  it("state persists across StateStore instances (same dir)", () => {
    const again = new StateStore(dir);
    assert.equal(again.runsToday(), DEFAULT_POLICY.caps.max_runs_per_day);
    assert.equal(again.prsFor("GHSA-xvch-5gv4-984h"), 1);
    assert.equal(again.hasSeen("minimist@npm", "GHSA-xvch-5gv4-984h"), true);
  });
});
