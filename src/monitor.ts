// monitor.ts — live monitoring server.
// Real-time view of what the agent is doing right now and why: current
// step, tool calls, decisions, cost so far. Serves a tiny status page +
// JSON. POST /stop engages the kill switch (writes the STOP file, which
// the running agent checks before every step).
// Zero dependencies: node:http only.

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { KillSwitch } from "./killswitch.js";

export interface RunStatus {
  run_id: string | null;
  state: "idle" | "running" | "stopped" | "done" | "failed";
  step: string | null;
  last_action: string | null;
  tool_calls: number;
  decisions: string[];
  cost_usd: number;
  started_at: string | null;
  audit_file: string | null;
}

export class Monitor {
  private status: RunStatus = {
    run_id: null,
    state: "idle",
    step: null,
    last_action: null,
    tool_calls: 0,
    decisions: [],
    cost_usd: 0,
    started_at: null,
    audit_file: null,
  };
  private killSwitch: KillSwitch;
  private tracesDir: string;

  constructor(workdir: string, tracesDir: string) {
    this.killSwitch = new KillSwitch(workdir);
    this.tracesDir = tracesDir;
  }

  get snapshot(): RunStatus {
    return structuredClone(this.status);
  }

  update(patch: Partial<RunStatus>): void {
    this.status = { ...this.status, ...patch };
  }

  noteDecision(text: string): void {
    this.status.decisions.push(`${new Date().toISOString()} ${text}`);
  }

  noteToolCall(action: string): void {
    this.status.tool_calls++;
    this.status.last_action = action;
  }

  listen(port: number): void {
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://localhost");
      if (req.method === "POST" && url.pathname === "/stop") {
        this.killSwitch.engage("POST /stop from monitor");
        this.update({ state: "stopped" });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, stopped: true }));
        return;
      }
      if (url.pathname === "/status") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ...this.snapshot, kill_switch_engaged: this.killSwitch.isStopped() }, null, 2));
        return;
      }
      if (url.pathname === "/") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(this.renderPage());
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    server.listen(port, () => {
      console.log(`[monitor] listening on http://localhost:${port} — POST /stop to halt`);
    });
  }

  private renderPage(): string {
    const s = this.status;
    const rows = s.decisions.slice(-20).map((d) => `<li>${escapeHtml(d)}</li>`).join("");
    return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="2"><title>VulnPatch — live</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem}h1{font-size:1.4rem}.state{font-weight:700}.stop{color:#b00}</style></head><body>
<h1>VulnPatch — live monitoring</h1>
<p>State: <span class="state">${escapeHtml(s.state)}</span> · Run: ${escapeHtml(s.run_id ?? "—")}</p>
<p>Step: ${escapeHtml(s.step ?? "—")}</p>
<p>Last action: ${escapeHtml(s.last_action ?? "—")} · Tool calls: ${s.tool_calls} · Cost so far: $${s.cost_usd.toFixed(4)}</p>
<p>Kill switch: ${this.killSwitch.isStopped() ? '<span class="stop">ENGAGED</span>' : "clear"}</p>
<h2>Decisions</h2><ul>${rows || "<li>(none yet)</li>"}</ul>
<form method="post" action="/stop"><button type="submit" style="background:#b00;color:#fff;border:0;padding:.6rem 1.2rem;font-size:1rem;cursor:pointer">STOP THE AGENT</button></form>
<p><a href="/status">JSON status</a></p></body></html>`;
  }
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function readLatestAudit(tracesDir: string, runId: string): string {
  const p = join(tracesDir, `${runId}.jsonl`);
  return existsSync(p) ? readFileSync(p, "utf8") : "";
}
