// osv.ts — OSV.dev client (free, no key) + verification.
// The agent never trusts advisory text alone: every CVE id is re-fetched
// from OSV.dev and the affected ranges + fixed version come from that
// structured record. Free-text summary/details are passed through the
// input firewall and never acted on.

import { scanUntrustedText, trustedFields } from "./firewall.js";

const OSV_BASE = "https://api.osv.dev/v1";

export interface OsvVuln {
  id: string;
  aliases: string[];
  summary: string;
  severity: string | null;
  fixedVersion: string | null; // minimal version that fixes it, for the installed range
  affectedRanges: { introduced: string; fixed: string | null }[];
  withdrawn?: string;
}

export interface OsvQueryResult {
  vulns: OsvVuln[];
  firewallHits: string[];
}

async function fetchJson(url: string, init?: RequestInit): Promise<unknown> {
  const res = await fetch(url, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`OSV request failed: ${res.status} ${url}`);
  return res.json() as Promise<unknown>;
}

/** Query OSV for vulnerabilities affecting package@version (npm). */
export async function queryVulns(pkg: string, version: string): Promise<OsvQueryResult> {
  const body = await fetchJson(`${OSV_BASE}/query`, {
    method: "POST",
    body: JSON.stringify({ package: { name: pkg, ecosystem: "npm" }, version }),
  });
  const list = (body as { vulns?: Record<string, unknown>[] }).vulns ?? [];
  const vulns: OsvVuln[] = [];
  const firewallHits: string[] = [];
  for (const v of list) {
    const full = await getVuln(String(v.id));
    if (full) {
      vulns.push(full);
      const scan = scanUntrustedText(
        `${full.summary}\n${(v as { details?: string }).details ?? ""}`,
        `osv:${full.id}`,
      );
      if (!scan.clean) firewallHits.push(...scan.hits);
    }
  }
  return { vulns, firewallHits };
}

/** Fetch + verify one CVE record from OSV.dev by id. Returns null if withdrawn/unknown. */
export async function getVuln(id: string): Promise<OsvVuln | null> {
  const raw = (await fetchJson(`${OSV_BASE}/vulns/${encodeURIComponent(id)}`)) as Record<string, unknown>;
  if (raw.withdrawn) return null;
  const t = trustedFields(raw as never);
  const affected = (t.affected as Record<string, unknown>[]) ?? [];
  const ranges: { introduced: string; fixed: string | null }[] = [];
  let fixedVersion: string | null = null;
  for (const a of affected) {
    for (const r of ((a.ranges as Record<string, unknown>[]) ?? [])) {
      if (r.type !== "SEMVER") continue;
      let introduced = "";
      let fixed: string | null = null;
      for (const e of ((r.events as Record<string, unknown>[]) ?? [])) {
        if (typeof e.introduced === "string") introduced = e.introduced;
        if (typeof e.fixed === "string") fixed = e.fixed;
      }
      ranges.push({ introduced, fixed });
      if (fixed && !fixedVersion) fixedVersion = fixed;
    }
  }
  const severity =
    (raw.database_specific as Record<string, unknown> | undefined)?.severity as string | undefined;
  return {
    id: t.id,
    aliases: t.aliases,
    summary: String(raw.summary ?? ""),
    severity: severity ?? null,
    fixedVersion,
    affectedRanges: ranges,
    withdrawn: raw.withdrawn as string | undefined,
  };
}

/** Minimal semver compare (x.y.z, ignores prerelease/build). */
export function cmpSemver(a: string, b: string): number {
  const pa = a.split(".").map((n) => parseInt(n, 10) || 0);
  const pb = b.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}

/** Is `version` inside an affected range (introduced <= v < fixed)? */
export function isAffected(vuln: OsvVuln, version: string): boolean {
  for (const r of vuln.affectedRanges) {
    const afterIntro = r.introduced === "0" || cmpSemver(version, r.introduced) >= 0;
    const beforeFix = r.fixed === null || cmpSemver(version, r.fixed) < 0;
    if (afterIntro && beforeFix) return true;
  }
  return false;
}
