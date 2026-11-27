// policy.test.mjs — policy.yaml is the only authority: repo allowlist,
// action allowlist, caps, and the patcher file allowlist.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_POLICY, loadPolicy, repoAllowed, actionAllowed, fileEditable } from "../dist/policy.js";

const POLICY_PATH = new URL("../policy.yaml", import.meta.url).pathname;

describe("policy predicates (defaults)", () => {
  it("default policy denies all repos and caps PRs/CVE at 1, runs/day at 3", () => {
    assert.deepEqual(DEFAULT_POLICY.repos, []);
    assert.equal(DEFAULT_POLICY.caps.max_prs_per_cve, 1);
    assert.equal(DEFAULT_POLICY.caps.max_runs_per_day, 3);
    assert.equal(DEFAULT_POLICY.caps.max_files_changed, 2);
    assert.equal(repoAllowed(DEFAULT_POLICY, "demo/vulnpatch-demo"), false);
  });

  it("action allowlist gates each action independently", () => {
    const p = structuredClone(DEFAULT_POLICY);
    p.actions.pull_request = false;
    assert.equal(actionAllowed(p, "pull_request"), false);
    assert.equal(actionAllowed(p, "issue"), true);
    assert.equal(actionAllowed(p, "branch"), true);
    assert.equal(actionAllowed(p, "commit"), true);
  });

  it("patcher file allowlist: only package.json + package-lock.json", () => {
    assert.equal(fileEditable(DEFAULT_POLICY, "package.json"), true);
    assert.equal(fileEditable(DEFAULT_POLICY, "package-lock.json"), true);
    for (const f of ["src/index.js", "README.md", ".env", "policy.yaml", "package.json.bak", "../secret.txt"]) {
      assert.equal(fileEditable(DEFAULT_POLICY, f), false, f);
    }
  });
});

describe("policy.yaml (shipped file)", () => {
  it("loads and allows exactly the demo repo", () => {
    const p = loadPolicy(POLICY_PATH);
    assert.deepEqual(p.repos, ["demo/vulnpatch-demo"]);
    assert.equal(repoAllowed(p, "demo/vulnpatch-demo"), true);
    assert.equal(repoAllowed(p, "pikyoe/vulnpatch"), false);
    assert.equal(repoAllowed(p, "evil/repo"), false);
  });

  it("loads caps and actions as shipped", () => {
    const p = loadPolicy(POLICY_PATH);
    assert.equal(p.caps.max_prs_per_cve, 1);
    assert.equal(p.caps.max_runs_per_day, 3);
    assert.equal(p.caps.max_files_changed, 2);
    assert.equal(p.caps.max_test_seconds, 300);
    assert.equal(actionAllowed(p, "pull_request"), true);
    assert.equal(actionAllowed(p, "issue"), true);
    assert.equal(actionAllowed(p, "branch"), true);
    assert.equal(actionAllowed(p, "commit"), true);
    assert.deepEqual(p.patcher.allowed_files, ["package.json", "package-lock.json"]);
    assert.equal(p.llm.enabled, false);
  });

  it("missing file falls back to defaults (deny-by-default)", () => {
    const p = loadPolicy("/nonexistent/policy.yaml");
    assert.deepEqual(p.repos, []);
    assert.equal(repoAllowed(p, "demo/vulnpatch-demo"), false);
  });
});
