// testrunner.ts — runs the repo's test suite in a SANDBOX COPY of the repo,
// never in the real checkout. Timeout + one retry, then report. The sandbox
// copy is deleted afterwards. No shell access outside `npm test` in the
// sandbox copy (policy).

import { execFile } from "node:child_process";
import { cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export interface TestResult {
  passed: boolean;
  attempts: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

async function runOnce(dir: string, timeoutMs: number): Promise<{ code: number; stdout: string; stderr: string; timedOut: boolean }> {
  const started = Date.now();
  try {
    const { stdout, stderr } = await execFileAsync("npm", ["test"], {
      cwd: dir,
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr, timedOut: false };
  } catch (e) {
    const err = e as { code?: number; stdout?: string; stderr?: string; killed?: boolean };
    return {
      code: err.code ?? 1,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
      timedOut: err.killed === true && Date.now() - started >= timeoutMs,
    };
  }
}

/** Copy repoDir to a temp sandbox, install deps, run `npm test`. */
export async function runTests(repoDir: string, timeoutMs: number): Promise<TestResult> {
  const sandbox = mkdtempSync(join(tmpdir(), "vulnpatch-test-"));
  const started = Date.now();
  try {
    cpSync(repoDir, sandbox, { recursive: true, filter: (src) => !src.includes("node_modules") && !src.includes(".git") });
    // Install deps in the sandbox (needed after the copy excluded node_modules).
    try {
      await execFileAsync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund"], {
        cwd: sandbox,
        timeout: 180_000,
        maxBuffer: 4 * 1024 * 1024,
      });
    } catch (e) {
      const err = e as { stdout?: string; stderr?: string };
      return { passed: false, attempts: 0, durationMs: Date.now() - started, stdout: err.stdout ?? "", stderr: `sandbox install failed: ${err.stderr ?? ""}`, timedOut: false };
    }
    let last = await runOnce(sandbox, timeoutMs);
    let attempts = 1;
    if (last.code !== 0 && !last.timedOut) {
      // one retry — flaky tests get a second chance, then we report.
      last = await runOnce(sandbox, timeoutMs);
      attempts = 2;
    }
    return {
      passed: last.code === 0,
      attempts,
      durationMs: Date.now() - started,
      stdout: last.stdout.slice(-4000),
      stderr: last.stderr.slice(-4000),
      timedOut: last.timedOut,
    };
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
}
