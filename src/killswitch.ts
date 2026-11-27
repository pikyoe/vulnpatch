// killswitch.ts — three independent stops, checked before EVERY action.
// Any one of them halts the run within one step and logs the halt:
//   1. a STOP file in the working directory (human drops it in, run stops)
//   2. env var VULNPATCH_STOP=1
//   3. POST /stop on the monitoring server (writes the same STOP file, so
//      the CLI process sees it even though the server is a separate process)
// A stopped run never resumes mid-pipeline: it exits, and the audit log
// records exactly where it stopped.

import { existsSync, writeFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";

export const STOP_FILE = "STOP";

export class KillSwitch {
  private workdir: string;

  constructor(workdir: string) {
    this.workdir = workdir;
  }

  get stopPath(): string {
    return join(this.workdir, STOP_FILE);
  }

  /** True if ANY stop signal is present. Checked before every action. */
  isStopped(): boolean {
    if (process.env.VULNPATCH_STOP === "1") return true;
    if (existsSync(this.stopPath)) return true;
    return false;
  }

  /** Human/API stop: create the STOP file. */
  engage(reason: string): void {
    writeFileSync(this.stopPath, `${new Date().toISOString()} ${reason}\n`);
  }

  /** Clear the STOP file (human action only — the agent never clears it). */
  clear(): void {
    if (existsSync(this.stopPath)) unlinkSync(this.stopPath);
  }

  /** Throw if stopped — call at the top of every pipeline step. */
  check(step: string): void {
    if (this.isStopped()) {
      throw new KillSwitchError(`Kill switch engaged before step "${step}"`);
    }
  }
}

export class KillSwitchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KillSwitchError";
  }
}
