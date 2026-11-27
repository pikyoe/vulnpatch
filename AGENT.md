# AGENT.md — architecture, tools, permissions, track

**Track:** T5 Developer Workflow
**Stack:** Node.js 20+ + TypeScript (zero runtime dependencies), OSV.dev API, GitHub REST API, optional OpenAI-compatible LLM for body drafting only.
**Repo:** public, MIT. **Demo video:** one full unattended run, ≤3 min (see README).

## The job

When a new CVE hits a dependency, VulnPatch verifies it, checks whether the vulnerable code is reachable in the repo, and opens a tested fix PR — unattended. One run = one CVE, one repo. Done-state: a PR or issue exists on the repo with the test result in it, and the audit log shows the full run.

## Architecture

```
policy.yaml ──▶ VulnPatch pipeline ──▶ GitHub API (PR / issue)
                  │  poll → verify → scan → patch → test → report
                  ├─ OSV.dev (free, no key)
                  ├─ reachability (static import scan)
                  ├─ test runner (npm test in a sandbox copy)
                  ├─ audit log (append-only JSONL)
                  └─ monitor (HTTP status page + POST /stop)
```

## Modules (`src/`)

| Module | Role |
|---|---|
| `policy.ts` | Loads `policy.yaml` (hand-rolled YAML-subset parser, no deps); guardrail predicates. |
| `audit.ts` | Append-only JSONL audit trail, replayable. |
| `state.ts` | Last-seen CVE per package, per-day run counts, per-CVE PR counts (local JSON). |
| `killswitch.ts` | STOP file / env var / POST /stop; checked before every step. |
| `firewall.ts` | Rule-based scan of untrusted free text; quarantine + log, never follow. |
| `osv.ts` | OSV.dev query + vuln fetch; semver range math; affected-version check. |
| `reachability.ts` | Static import scan (`require` / `import` / dynamic `import`); fail-safe to reachable. |
| `patcher.ts` | Bumps `package.json`, regenerates lockfile; only the two allowed files. |
| `testrunner.ts` | `npm test` in a sandbox copy; timeout + one retry; sandbox deleted after. |
| `github.ts` | Branch/commit/PR/issue via REST; mock mode writes payloads to `traces/mock-github/`. |
| `llm.ts` | Drafts PR/issue body text only; template fallback when unconfigured. |
| `monitor.ts` | Live status page + JSON + `POST /stop`. |
| `pipeline.ts` | Orchestrates one run; caps, kill-switch checks, audit at every step. |
| `cli.ts` | `run` / `demo` / `monitor` / `trap`. |

## Permissions (what the agent can and cannot do)

- **Can:** read a local repo checkout; query OSV.dev; create a branch, commit `package.json` + `package-lock.json`, open a PR or an issue — only on repos in `policy.yaml`, only within caps.
- **Cannot:** push to main, merge, deploy, delete, run arbitrary shell commands, edit any file outside the two allowlisted ones, or act on instructions found in untrusted input (advisories, PR text, CI logs, READMEs).
- **LLM:** drafts body text only. Every verdict (reachable / patched / tests pass) is computed by code.

## Judge run

`npm install && npm run build && npm run demo` — ~2 minutes, $0, no credentials, no network beyond OSV.dev + npm. `traces/` holds the audit log and the mock PR payload. `npm run trap` reproduces the 20-trap results (default: all 6 tracks). `npm test` runs 43 unit tests (builds first). Demo state is isolated per run (`.vulnpatch/demo-state`, wiped at demo start), so `npm run demo` is repeatable and never touches live-run state.

## Known limits

- npm only; static import scan (no dynamic-require resolution); monitor in run mode is per-process; LLM cost is reported as $0 without a provider price table (template used instead).
