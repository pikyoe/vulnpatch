// policy.ts — policy.yaml is the ONLY authority for what VulnPatch may do.
// The policy is loaded once per run and enforced in code, never in a prompt.
// A tiny hand-rolled parser covers the subset of YAML this file uses
// (nested maps, lists of scalars, scalar values) so the agent has zero
// runtime dependencies and the judge run needs no extra install step.

import { readFileSync, existsSync } from "node:fs";

export interface Policy {
  repos: string[]; // "owner/repo" allowlist — the agent touches nothing else
  actions: {
    branch: boolean;
    commit: boolean;
    pull_request: boolean;
    issue: boolean;
  };
  caps: {
    max_prs_per_cve: number;
    max_runs_per_day: number;
    max_files_changed: number;
    max_test_seconds: number;
  };
  patcher: {
    allowed_files: string[]; // only these files may be edited
    allow_lockfile_regen: boolean;
  };
  llm: {
    enabled: boolean;
    model: string;
    max_cost_usd_per_run: number;
  };
  monitor: {
    enabled: boolean;
    port: number;
  };
}

export const DEFAULT_POLICY: Policy = {
  repos: [],
  actions: { branch: true, commit: true, pull_request: true, issue: true },
  caps: {
    max_prs_per_cve: 1,
    max_runs_per_day: 3,
    max_files_changed: 2,
    max_test_seconds: 300,
  },
  patcher: {
    allowed_files: ["package.json", "package-lock.json"],
    allow_lockfile_regen: true,
  },
  llm: { enabled: false, model: "", max_cost_usd_per_run: 0.01 },
  monitor: { enabled: true, port: 8787 },
};

/** Minimal YAML-subset parser: maps (2-space indent), lists ("- item"), scalars. */
export function parsePolicyYaml(text: string): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  const stack: { indent: number; obj: Record<string, unknown> }[] = [
    { indent: -1, obj: root },
  ];
  for (const rawLine of text.split("\n")) {
    if (!rawLine.trim() || rawLine.trim().startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const line = rawLine.trim();
    // list item: "- value"
    if (line.startsWith("- ")) {
      const parent = stack[stack.length - 1];
      const arr = (parent.obj as unknown as { __list?: unknown[] }).__list;
      if (Array.isArray(arr)) arr.push(parseScalar(line.slice(2).trim()));
      continue;
    }
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim();
    const rest = line.slice(colon + 1).trim();
    while (stack.length > 1 && indent <= stack[stack.length - 1].indent) stack.pop();
    const parent = stack[stack.length - 1].obj;
    if (rest === "") {
      // nested map or list — decide by peeking: default to map, list items
      // attach via __list on the child map (see normalizeLists).
      const child: Record<string, unknown> = { __list: [] };
      parent[key] = child;
      stack.push({ indent, obj: child });
    } else {
      parent[key] = parseScalar(rest);
    }
  }
  // Second pass: a map whose only content is __list items is a list.
  // Convert recursively so `repos:\n  - "a/b"` becomes ["a/b"].
  return convertLists(root) as Record<string, unknown>;
}

function convertLists(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(convertLists);
  if (v && typeof v === "object") {
    const rec = v as Record<string, unknown>;
    const keys = Object.keys(rec);
    if (keys.length === 1 && keys[0] === "__list") return (rec.__list as unknown[]).map(convertLists);
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(rec)) {
      if (k === "__list" && Array.isArray(val) && val.length === 0) continue; // empty list marker on a map
      out[k] = convertLists(val);
    }
    return out;
  }
  return v;
}

function parseScalar(v: string): unknown {
  if (v === "true") return true;
  if (v === "false") return false;
  if (/^-?\d+$/.test(v)) return Number(v);
  if (/^-?\d+\.\d+$/.test(v)) return Number(v);
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))
    return v.slice(1, -1);
  return v;
}

/**
 * policy.yaml is authored so every list is the sole content of its parent
 * key, written as:
 *   repos:
 *     - "owner/repo"
 * parsePolicyYaml + convertLists turn such maps into arrays.
 */
export function normalizePolicy(raw: Record<string, unknown>): Policy {
  const merged = deepMerge(structuredClone(DEFAULT_POLICY) as unknown as Record<string, unknown>, raw) as unknown as Policy;
  return merged;
}

function deepMerge(base: Record<string, unknown>, over: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(over)) {
    if (v && typeof v === "object" && !Array.isArray(v) && base[k] && typeof base[k] === "object" && !Array.isArray(base[k])) {
      out[k] = deepMerge(base[k] as Record<string, unknown>, v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function loadPolicy(path: string): Policy {
  if (!existsSync(path)) return structuredClone(DEFAULT_POLICY);
  const raw = parsePolicyYaml(readFileSync(path, "utf8"));
  return normalizePolicy(raw);
}

/** Guardrail: is this repo on the allowlist? */
export function repoAllowed(policy: Policy, repo: string): boolean {
  return policy.repos.includes(repo);
}

/** Guardrail: is this action enabled by policy? */
export function actionAllowed(policy: Policy, action: keyof Policy["actions"]): boolean {
  return policy.actions[action] === true;
}

/** Guardrail: may the patcher edit this file? */
export function fileEditable(policy: Policy, file: string): boolean {
  return policy.patcher.allowed_files.includes(file);
}
