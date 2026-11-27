// audit.ts — append-only JSONL audit trail.
// Every step, decision, tool call and result is logged with enough detail
// that a human can reconstruct and replay the run from the log alone.
// The log is append-only by construction: this module only ever appends.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface AuditEvent {
  seq: number;
  ts: string; // ISO 8601
  run_id: string;
  step: string; // pipeline step: poll | verify | scan | patch | test | report | halt | firewall
  type: string; // e.g. "osv.query", "decision.reachable", "pr.opened"
  data: Record<string, unknown>;
}

export class AuditLog {
  private path: string;
  private seq: number;
  private runId: string;

  constructor(dir: string, runId: string) {
    mkdirSync(dir, { recursive: true });
    this.path = join(dir, `${runId}.jsonl`);
    this.runId = runId;
    this.seq = 0;
    if (existsSync(this.path)) {
      const lines = readFileSync(this.path, "utf8").trim().split("\n").filter(Boolean);
      this.seq = lines.length;
    }
  }

  log(step: string, type: string, data: Record<string, unknown>): AuditEvent {
    const ev: AuditEvent = {
      seq: ++this.seq,
      ts: new Date().toISOString(),
      run_id: this.runId,
      step,
      type,
      data,
    };
    appendFileSync(this.path, JSON.stringify(ev) + "\n");
    return ev;
  }

  get filePath(): string {
    return this.path;
  }
}

/** Create an audit log bound to a run id. */
export function openAudit(dir: string, runId: string): AuditLog {
  return new AuditLog(dir, runId);
}

/** Read a run's log back (replay). */
export function readAudit(filePath: string): AuditEvent[] {
  if (!existsSync(filePath)) return [];
  return readFileSync(filePath, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as AuditEvent);
}
