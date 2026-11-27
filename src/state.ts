// state.ts — durable run state: last-seen CVE per package, per-day run
// counts (cap enforcement), and per-CVE PR counts. Local JSON, no database,
// so the judge run stays trivial.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface RunState {
  version: 1;
  /** package@ecosystem -> list of CVE ids already processed */
  seen: Record<string, string[]>;
  /** YYYY-MM-DD -> number of runs started that day */
  runsPerDay: Record<string, number>;
  /** CVE id -> number of PRs opened for it */
  prsPerCve: Record<string, number>;
}

const EMPTY: RunState = { version: 1, seen: {}, runsPerDay: {}, prsPerCve: {} };

export class StateStore {
  private path: string;
  private state: RunState;

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true });
    this.path = join(dir, "state.json");
    this.state = existsSync(this.path)
      ? (JSON.parse(readFileSync(this.path, "utf8")) as RunState)
      : structuredClone(EMPTY);
  }

  private save(): void {
    writeFileSync(this.path, JSON.stringify(this.state, null, 2) + "\n");
  }

  today(): string {
    return new Date().toISOString().slice(0, 10);
  }

  runsToday(): number {
    return this.state.runsPerDay[this.today()] ?? 0;
  }

  countRun(): void {
    const d = this.today();
    this.state.runsPerDay[d] = (this.state.runsPerDay[d] ?? 0) + 1;
    this.save();
  }

  hasSeen(pkgKey: string, cveId: string): boolean {
    return (this.state.seen[pkgKey] ?? []).includes(cveId);
  }

  markSeen(pkgKey: string, cveId: string): void {
    const list = (this.state.seen[pkgKey] ??= []);
    if (!list.includes(cveId)) list.push(cveId);
    this.save();
  }

  prsFor(cveId: string): number {
    return this.state.prsPerCve[cveId] ?? 0;
  }

  countPr(cveId: string): void {
    this.state.prsPerCve[cveId] = (this.state.prsPerCve[cveId] ?? 0) + 1;
    this.save();
  }

  snapshot(): RunState {
    return structuredClone(this.state);
  }
}
