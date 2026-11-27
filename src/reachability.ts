// reachability.ts — static import scan.
// Is the vulnerable module actually imported/called anywhere in the repo?
// The verdict is computed by rules and code, never by the LLM.
// If the scan is inconclusive, default to "treat as reachable" and say so
// in the PR — a false negative (missing a real use) is worse than a
// false positive here.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, extname } from "node:path";

export interface ReachabilityEvidence {
  file: string;
  line: number;
  text: string;
}

export interface ReachabilityResult {
  reachable: boolean;
  inconclusive: boolean;
  evidence: ReachabilityEvidence[];
  filesScanned: number;
}

// require('x'), require("x"), import ... from 'x', import('x'), import 'x'
const IMPORT_RES = [
  /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  /from\s+['"]([^'"]+)['"]/g,
  /import\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  /import\s+['"]([^'"]+)['"]/g,
];

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".vulnpatch"]);

function* walk(dir: string): Generator<string> {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    const st = statSync(p);
    if (st.isDirectory()) {
      if (!SKIP_DIRS.has(entry)) yield* walk(p);
    } else if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"].includes(extname(entry))) {
      yield p;
    }
  }
}

/** Resolve an import specifier to its top-level package name. */
export function packageOf(spec: string): string | null {
  if (spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("node:")) return null;
  const parts = spec.split("/");
  return spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
}

/** Scan a repo for imports of `pkg`. */
export function scanReachability(repoDir: string, pkg: string): ReachabilityResult {
  const evidence: ReachabilityEvidence[] = [];
  let filesScanned = 0;
  let inconclusive = false;
  for (const file of walk(repoDir)) {
    filesScanned++;
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      inconclusive = true;
      continue;
    }
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      for (const re of IMPORT_RES) {
        re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = re.exec(lines[i])) !== null) {
          if (packageOf(m[1]) === pkg) {
            evidence.push({ file: relative(repoDir, file), line: i + 1, text: lines[i].trim().slice(0, 200) });
          }
        }
      }
    }
  }
  return { reachable: evidence.length > 0, inconclusive, evidence, filesScanned };
}
