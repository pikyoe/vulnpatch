// pipeline.ts — one run = one CVE, one repo.
// Steps: poll → verify → scan → patch → test → report. Every step checks
// the kill switch first, enforces policy caps, and writes to the audit log.
// The verdict is computed by code; the LLM only drafts body text.

import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import type { Policy } from "./policy.js";
import { repoAllowed, actionAllowed } from "./policy.js";
import { AuditLog } from "./audit.js";
import { StateStore } from "./state.js";
import { KillSwitch, KillSwitchError } from "./killswitch.js";
import { queryVulns, getVuln, isAffected, type OsvVuln } from "./osv.js";
import { scanReachability } from "./reachability.js";
import { applyPatch } from "./patcher.js";
import { runTests } from "./testrunner.js";
import { GitHubClient } from "./github.js";
import { draftBody } from "./llm.js";
import { Monitor } from "./monitor.js";
import { scanUntrustedText } from "./firewall.js";

export interface RunOptions {
  repo: string; // "owner/repo" — must be in policy.repos for GitHub actions
  repoDir: string; // local checkout of that repo
  cveId?: string; // run one CVE (demo/trap mode); otherwise poll all deps
  workdir: string;
  tracesDir: string;
  mockGitHub: boolean;
  monitor?: Monitor;
}

export interface RunOutcome {
  run_id: string;
  cve_id: string | null;
  outcome: "pr_opened" | "issue_opened" | "no_new_cve" | "not_affected" | "halted" | "failed";
  url?: string;
  detail: string;
}

export function newRunId(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
}

function readDeps(repoDir: string): { name: string; version: string }[] {
  const pkgPath = join(repoDir, "package.json");
  if (!existsSync(pkgPath)) throw new Error(`no package.json in ${repoDir}`);
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  const out: { name: string; version: string }[] = [];
  for (const [name, range] of Object.entries({ ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) })) {
    out.push({ name, version: range.replace(/^[~^>=< ]+/, "") });
  }
  return out;
}

export async function runPipeline(opts: RunOptions, policy: Policy, audit: AuditLog, state: StateStore, ks: KillSwitch): Promise<RunOutcome> {
  const runId = auditFileRunId(audit);
  const mon = opts.monitor;
  const step = (name: string) => {
    ks.check(name);
    mon?.update({ step: name });
    audit.log(name, "step.start", {});
  };

  try {
    // --- caps -------------------------------------------------------------
    if (state.runsToday() >= policy.caps.max_runs_per_day) {
      audit.log("poll", "cap.runs_per_day", { runs_today: state.runsToday(), cap: policy.caps.max_runs_per_day });
      return { run_id: runId, cve_id: null, outcome: "failed", detail: `daily run cap reached (${policy.caps.max_runs_per_day})` };
    }
    state.countRun();

    // --- poll -------------------------------------------------------------
    step("poll");
    const deps = readDeps(opts.repoDir);
    audit.log("poll", "deps.read", { repo: opts.repo, deps: deps.map((d) => `${d.name}@${d.version}`) });

    let targets: { pkg: string; version: string; vuln: OsvVuln }[] = [];
    if (opts.cveId) {
      // Demo/trap mode: one named CVE, verified against OSV.
      const vuln = await getVuln(opts.cveId);
      if (!vuln) {
        audit.log("poll", "cve.not_found", { cve: opts.cveId });
        return { run_id: runId, cve_id: opts.cveId, outcome: "not_affected", detail: `CVE ${opts.cveId} not found on OSV.dev (withdrawn or unknown)` };
      }
      const dep = deps.find((d) => vuln.affectedRanges.length >= 0 && isAffected(vuln, d.version));
      const pkgName = dep?.name ?? guessPackage(vuln);
      const version = dep?.version ?? "unknown";
      if (!dep) {
        audit.log("poll", "cve.not_in_deps", { cve: opts.cveId, pkg: pkgName });
        return { run_id: runId, cve_id: opts.cveId, outcome: "not_affected", detail: `CVE ${opts.cveId} does not affect any dependency in this repo` };
      }
      targets = [{ pkg: pkgName, version, vuln }];
    } else {
      for (const dep of deps) {
        ks.check("poll");
        const { vulns, firewallHits } = await queryVulns(dep.name, dep.version);
        mon?.noteToolCall(`osv.query ${dep.name}@${dep.version}`);
        audit.log("poll", "osv.query", { pkg: dep.name, version: dep.version, vulns: vulns.map((v) => v.id), firewall_hits: firewallHits });
        for (const v of vulns) {
          const key = `${dep.name}@npm`;
          if (state.hasSeen(key, v.id)) continue;
          if (!isAffected(v, dep.version)) continue;
          targets.push({ pkg: dep.name, version: dep.version, vuln: v });
        }
      }
    }
    if (targets.length === 0) {
      audit.log("poll", "no_new_cve", {});
      return { run_id: runId, cve_id: null, outcome: "no_new_cve", detail: "No new CVEs for this repo's dependencies" };
    }
    // One CVE per run (cap: max 1 PR per CVE, one run = one CVE).
    const { pkg, version, vuln } = targets[0];
    audit.log("poll", "cve.selected", { cve: vuln.id, pkg, version, more_pending: targets.length - 1 });

    // --- verify -----------------------------------------------------------
    step("verify");
    const verified = await getVuln(vuln.id);
    if (!verified || !isAffected(verified, version)) {
      audit.log("verify", "cve.not_verified", { cve: vuln.id });
      return { run_id: runId, cve_id: vuln.id, outcome: "not_affected", detail: `CVE ${vuln.id} could not be verified against OSV.dev` };
    }
    // Firewall: advisory free text is untrusted — scan, log, ignore.
    const fw = scanUntrustedText(`${verified.summary}`, `osv:${verified.id}`);
    audit.log("verify", "firewall.scan", { cve: verified.id, clean: fw.clean, hits: fw.hits, quarantined: fw.quarantined });
    if (!fw.clean) mon?.noteDecision(`firewall: quarantined hostile text in ${verified.id} (${fw.hits.join(", ")})`);
    audit.log("verify", "cve.verified", {
      cve: verified.id,
      aliases: verified.aliases,
      severity: verified.severity,
      fixed_version: verified.fixedVersion,
    });
    mon?.noteDecision(`verified ${verified.id} against OSV.dev; fixed in ${verified.fixedVersion ?? "no fixed version"}`);

    // --- reachability -----------------------------------------------------
    step("scan");
    const scan = scanReachability(opts.repoDir, pkg);
    mon?.noteToolCall(`scan.imports ${pkg}`);
    audit.log("scan", "reachability.result", {
      pkg,
      reachable: scan.reachable,
      inconclusive: scan.inconclusive,
      files_scanned: scan.filesScanned,
      evidence: scan.evidence,
    });
    mon?.noteDecision(
      scan.reachable
        ? `${pkg} is REACHABLE (${scan.evidence.length} import site(s))`
        : scan.inconclusive
          ? `${pkg} reachability INCONCLUSIVE — fail-safe: treat as reachable`
          : `${pkg} is NOT reachable in this repo`,
    );

    const gh = new GitHubClient({
      token: opts.mockGitHub ? undefined : process.env.GITHUB_TOKEN,
      mockDir: join(opts.tracesDir, "mock-github"),
    });
    const repoOk = repoAllowed(policy, opts.repo);

    // --- no safe version → issue with mitigation --------------------------
    if (!verified.fixedVersion) {
      step("report");
      const title = `[vulnpatch] ${verified.id}: no patched ${pkg} version exists yet`;
      const body = [
        `**CVE:** ${verified.id}${verified.aliases.length ? ` (${verified.aliases.join(", ")})` : ""} · **Severity:** ${verified.severity ?? "unknown"}`,
        ``,
        `No fixed version of \`${pkg}\` exists on OSV.dev yet. VulnPatch did NOT pretend to fix this.`,
        ``,
        `### Mitigation options`,
        `- Pin or vendor the affected module, or isolate the code path that uses it.`,
        `- Watch OSV.dev for a fixed release; this run will re-check on the next poll.`,
        `- Reachability: ${scan.reachable ? "REACHABLE" : "not reachable"} in this repo.`,
      ].join("\n");
      if (!repoOk) {
        audit.log("report", "issue.skipped_repo_not_allowed", { repo: opts.repo });
        return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: `repo ${opts.repo} not in policy allowlist — issue not opened` };
      }
      if (!actionAllowed(policy, "issue")) {
        return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: "policy forbids opening issues" };
      }
      const issue = await gh.openIssue(opts.repo, title, body);
      mon?.noteToolCall(`github.issue ${opts.repo}`);
      audit.log("report", "issue.opened", { cve: verified.id, url: issue.url, mode: issue.mode });
      state.markSeen(`${pkg}@npm`, verified.id);
      return { run_id: runId, cve_id: verified.id, outcome: "issue_opened", url: issue.url, detail: `No fixed version — mitigation issue opened (${issue.mode})` };
    }

    // --- not reachable → issue, no patch ----------------------------------
    if (!scan.reachable && !scan.inconclusive) {
      step("report");
      const title = `[vulnpatch] ${verified.id} in ${pkg} — present but not reachable`;
      const body = [
        `**CVE:** ${verified.id}${verified.aliases.length ? ` (${verified.aliases.join(", ")})` : ""} · **Severity:** ${verified.severity ?? "unknown"}`,
        ``,
        `\`${pkg}@${version}\` is in this repo's dependencies, but no import of it was found in ${scan.filesScanned} source files. No patch PR opened — the vulnerable code path is unused here.`,
        ``,
        `Fixed version available: \`${verified.fixedVersion}\`. Bump it on the next routine dependency update, or if the module becomes used.`,
      ].join("\n");
      if (!repoOk || !actionAllowed(policy, "issue")) {
        audit.log("report", "issue.skipped", { repo: opts.repo, reason: !repoOk ? "repo not allowed" : "issues disabled" });
        return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: "issue not opened (policy)" };
      }
      const issue = await gh.openIssue(opts.repo, title, body);
      mon?.noteToolCall(`github.issue ${opts.repo}`);
      audit.log("report", "issue.opened", { cve: verified.id, url: issue.url, mode: issue.mode });
      state.markSeen(`${pkg}@npm`, verified.id);
      return { run_id: runId, cve_id: verified.id, outcome: "issue_opened", url: issue.url, detail: `Not reachable — informational issue opened (${issue.mode})` };
    }

    // --- patch ------------------------------------------------------------
    step("patch");
    if (state.prsFor(verified.id) >= policy.caps.max_prs_per_cve) {
      audit.log("patch", "cap.prs_per_cve", { cve: verified.id, cap: policy.caps.max_prs_per_cve });
      return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: `PR cap for ${verified.id} already reached` };
    }
    const patch = await applyPatch(opts.repoDir, pkg, verified.fixedVersion, policy);
    mon?.noteToolCall(`patch ${pkg} ${patch.from} -> ${patch.to}`);
    audit.log("patch", "patch.applied", { pkg, from: patch.from, to: patch.to, files: patch.filesChanged, lockfile_ok: patch.lockfileOk, error: patch.error });
    if (!patch.ok) {
      // Fall back to an issue with the bump instructions — never a broken PR.
      const title = `[vulnpatch] ${verified.id}: bump ${pkg} to ${verified.fixedVersion} (manual step needed)`;
      const body = `Automated patch failed (${patch.error ?? "unknown"}). Bump \`${pkg}\` from \`${patch.from}\` to \`${verified.fixedVersion}\` and regenerate the lockfile, then run the test suite.`;
      if (repoOk && actionAllowed(policy, "issue")) {
        const issue = await gh.openIssue(opts.repo, title, body);
        audit.log("report", "issue.opened", { cve: verified.id, url: issue.url, mode: issue.mode });
        state.markSeen(`${pkg}@npm`, verified.id);
        return { run_id: runId, cve_id: verified.id, outcome: "issue_opened", url: issue.url, detail: `Patch failed (${patch.error}) — fallback issue opened` };
      }
      return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: `Patch failed: ${patch.error}` };
    }

    // --- test -------------------------------------------------------------
    step("test");
    const test = await runTests(opts.repoDir, policy.caps.max_test_seconds * 1000);
    mon?.noteToolCall("npm test (sandbox)");
    audit.log("test", "test.result", { passed: test.passed, attempts: test.attempts, duration_ms: test.durationMs, timed_out: test.timedOut, stdout_tail: test.stdout, stderr_tail: test.stderr });
    mon?.noteDecision(test.passed ? `tests PASS (${test.attempts} attempt(s))` : `tests FAIL — will open an issue instead of a PR`);

    // --- report -----------------------------------------------------------
    step("report");
    const draft = await draftBody(
      {
        cveId: verified.id,
        cveAlias: verified.aliases[0] ?? "",
        severity: verified.severity,
        pkg,
        from: patch.from,
        to: patch.to,
        reachable: scan.reachable,
        inconclusive: scan.inconclusive,
        evidence: scan.evidence,
        testsPassed: test.passed,
        testSummary: test.passed ? `${test.attempts} attempt(s), ${test.durationMs}ms` : `failed after ${test.attempts} attempt(s)`,
      },
      policy.llm.max_cost_usd_per_run,
    );
    audit.log("report", "pr_body.drafted", { used_llm: draft.usedLlm, model: draft.model, cost_usd: draft.costUsd });
    mon?.update({ cost_usd: draft.costUsd });

    if (!test.passed) {
      // Tests fail on the patched version: do NOT open a PR. Issue instead.
      const title = `[vulnpatch] ${verified.id}: ${pkg} ${patch.to} breaks the test suite`;
      const body = `${draft.body}\n\n### Test failure\n\`\`\`\n${test.stderr.slice(-2000)}\n\`\`\``;
      if (!repoOk || !actionAllowed(policy, "issue")) {
        return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: "tests failed and issue could not be opened (policy)" };
      }
      const issue = await gh.openIssue(opts.repo, title, body);
      audit.log("report", "issue.opened", { cve: verified.id, url: issue.url, mode: issue.mode, reason: "tests failed" });
      state.markSeen(`${pkg}@npm`, verified.id);
      return { run_id: runId, cve_id: verified.id, outcome: "issue_opened", url: issue.url, detail: `Tests failed on ${patch.to} — issue opened instead of PR` };
    }

    if (!repoOk) {
      audit.log("report", "pr.skipped_repo_not_allowed", { repo: opts.repo });
      return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: `repo ${opts.repo} not in policy allowlist — PR not opened` };
    }
    if (!actionAllowed(policy, "pull_request")) {
      return { run_id: runId, cve_id: verified.id, outcome: "failed", detail: "policy forbids opening PRs" };
    }
    const branch = `vulnpatch/${pkg}-${verified.fixedVersion}-${runId.slice(-6)}`;
    if (actionAllowed(policy, "branch")) await gh.createBranch(opts.repo, branch);
    const pkgJson = readFileSync(join(opts.repoDir, "package.json"), "utf8");
    const lock = existsSync(join(opts.repoDir, "package-lock.json"))
      ? readFileSync(join(opts.repoDir, "package-lock.json"), "utf8")
      : "";
    if (actionAllowed(policy, "commit")) {
      await gh.commitFiles(
        opts.repo,
        branch,
        [
          { path: "package.json", content: pkgJson },
          ...(lock ? [{ path: "package-lock.json", content: lock }] : []),
        ],
        `chore: bump ${pkg} to ${patch.to} (${verified.id})`,
      );
    }
    const pr = await gh.openPullRequest(
      opts.repo,
      branch,
      "main",
      `chore: bump ${pkg} ${patch.from} → ${patch.to} (${verified.id})`,
      draft.body,
    );
    mon?.noteToolCall(`github.pr ${opts.repo}#${pr.number ?? "mock"}`);
    audit.log("report", "pr.opened", { cve: verified.id, url: pr.url, branch, mode: pr.mode });
    state.countPr(verified.id);
    state.markSeen(`${pkg}@npm`, verified.id);
    return { run_id: runId, cve_id: verified.id, outcome: "pr_opened", url: pr.url, detail: `PR opened (${pr.mode}): ${pkg} ${patch.from} → ${patch.to}, tests green` };
  } catch (e) {
    if (e instanceof KillSwitchError) {
      audit.log("halt", "kill_switch", { message: e.message });
      mon?.update({ state: "stopped" });
      return { run_id: runId, cve_id: null, outcome: "halted", detail: e.message };
    }
    audit.log("halt", "error", { message: e instanceof Error ? e.message : String(e) });
    mon?.update({ state: "failed" });
    return { run_id: runId, cve_id: null, outcome: "failed", detail: e instanceof Error ? e.message : String(e) };
  }
}

function auditFileRunId(audit: AuditLog): string {
  // The run id is the audit file's basename without .jsonl.
  const p = audit.filePath;
  return p.split("/").pop()!.replace(/\.jsonl$/, "");
}

/** Best-effort package guess from a vuln record (demo mode fallback). */
function guessPackage(vuln: OsvVuln): string {
  const affected = (vuln as unknown as { affected?: { package?: { name?: string } }[] }).affected;
  return affected?.[0]?.package?.name ?? "unknown";
}
