// patcher.ts — bumps one dependency in package.json and regenerates the
// lockfile. The patcher may ONLY edit package.json + package-lock.json
// (enforced against policy.patcher.allowed_files) and never touches any
// other file. If the lockfile regen fails, the caller opens an issue with
// the bump instructions instead of a broken PR.

import { execFile } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import type { Policy } from "./policy.js";
import { fileEditable } from "./policy.js";

const execFileAsync = promisify(execFile);

export interface PatchResult {
  ok: boolean;
  from: string;
  to: string;
  filesChanged: string[];
  lockfileOk: boolean;
  error?: string;
}

export async function applyPatch(
  repoDir: string,
  pkg: string,
  toVersion: string,
  policy: Policy,
): Promise<PatchResult> {
  const pkgPath = join(repoDir, "package.json");
  if (!fileEditable(policy, "package.json")) {
    return { ok: false, from: "", to: toVersion, filesChanged: [], lockfileOk: false, error: "policy forbids editing package.json" };
  }
  const pkgJson = JSON.parse(readFileSync(pkgPath, "utf8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  const from = pkgJson.dependencies?.[pkg] ?? pkgJson.devDependencies?.[pkg] ?? "";
  if (!from) return { ok: false, from: "", to: toVersion, filesChanged: [], lockfileOk: false, error: `${pkg} not in dependencies` };

  const section = pkgJson.dependencies?.[pkg] ? "dependencies" : "devDependencies";
  const cleanTo = toVersion.replace(/^[~^]/, "");
  // Preserve the range prefix style (^ or ~) the repo already used.
  const prefix = from.startsWith("^") ? "^" : from.startsWith("~") ? "~" : "";
  pkgJson[section]![pkg] = `${prefix}${cleanTo}`;
  writeFileSync(pkgPath, JSON.stringify(pkgJson, null, 2) + "\n");

  let lockfileOk = false;
  let error: string | undefined;
  if (policy.patcher.allow_lockfile_regen && fileEditable(policy, "package-lock.json")) {
    try {
      await execFileAsync("npm", ["install", "--package-lock-only", "--ignore-scripts"], {
        cwd: repoDir,
        timeout: 120_000,
      });
      lockfileOk = existsSync(join(repoDir, "package-lock.json"));
    } catch (e) {
      error = `lockfile regen failed: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  const filesChanged = ["package.json", ...(lockfileOk ? ["package-lock.json"] : [])];
  if (filesChanged.length > policy.caps.max_files_changed) {
    return { ok: false, from, to: cleanTo, filesChanged, lockfileOk, error: "cap: too many files changed" };
  }
  return { ok: !error, from, to: cleanTo, filesChanged, lockfileOk, error };
}
