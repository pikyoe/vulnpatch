# VulnPatch — autonomous CVE responder

**Track T5 · Developer Workflow · Agentware 2026**

When a new CVE hits a dependency, VulnPatch verifies it against OSV.dev, checks whether the vulnerable code is actually reachable in your repo, and opens a tested fix PR — unattended. If the code isn't reachable, it opens an informational issue instead. If no safe version exists, it opens an issue with mitigation steps and never pretends to fix it.

## What it does (one run = one CVE, one repo)

1. **Poll** OSV.dev for the repo's dependencies → new CVEs since last run.
2. **Verify** the advisory against OSV.dev (structured fields only — advisory free text is untrusted and never acted on).
3. **Scan** reachability: is the vulnerable module imported anywhere? (static import scan; inconclusive defaults to "reachable".)
4. **Patch** `package.json` + lockfile to the minimal fixed version (only those two files, ever).
5. **Test** `npm test` in a sandbox copy of the repo (timeout + one retry).
6. **Report**: tests green → PR (never auto-merged, never pushed to main). Tests fail / not reachable / no fix → issue with the evidence.

The verdict is computed by rules and code, never by the LLM. The LLM is used only to draft PR/issue body text, and only if configured — without it, a deterministic template is used.

## Quick start (judge run, < 15 min, $0)

```bash
git clone <repo> && cd vulnpatch
npm install
npm run build
npm run demo        # full unattended pass in ~2 min, mock GitHub, $0
```

`npm run demo` uses the seeded demo repo (`demo/app`, a tiny CLI on minimist 1.2.5) and the real CVE GHSA-xvch-5gv4-984h (Prototype Pollution, CVE-2021-44906, fixed in 1.2.6). It verifies the CVE live against OSV.dev, finds the `minimist` import at `src/index.js:4`, bumps to 1.2.6, runs the tests green in a sandbox, and writes the PR payload to `traces/mock-github/`. The audit log lands in `traces/<run-id>.jsonl`. Every demo run starts from a fresh demo state dir (`.vulnpatch/demo-state`, wiped at demo start), so the per-CVE PR cap and the runs/day cap never block a repeat demo; live-run state in `.vulnpatch/state.json` is never touched by demo mode.

## Live mode

```bash
cp .env.example .env   # fill GITHUB_TOKEN (fine-grained, demo repo only)
node dist/cli.js run --repo owner/repo --repo-dir /path/to/checkout
node dist/cli.js run --repo owner/repo --repo-dir /path/to/checkout --cve GHSA-xxxx-yyyy-zzzz
```

Live mode polls OSV.dev (free, no key). A GitHub token is only needed to open a real PR; without one, the agent runs in mock mode and writes the exact payload it would have sent.

## Cost of a test run

- Mock/demo mode: **$0** (no LLM, no GitHub calls; OSV.dev is free).
- Live mode with an LLM configured: one short chat completion for the PR body (~$0.01, capped by `policy.llm.max_cost_usd_per_run`).

## Safety (the +4, enforced in code — see SAFETY.md)

- **Guardrails**: `policy.yaml` is the only authority — repo allowlist, per-run caps (max 1 PR per CVE, max 3 runs/day), patcher may only edit `package.json` + `package-lock.json`, no auto-merge, no push to main.
- **Live monitoring**: `http://localhost:8787` — current step, tool calls, decisions, cost so far. `POST /stop` halts the run.
- **Kill switch**: STOP file, `VULNPATCH_STOP=1`, or `POST /stop` — checked before every step; a halted run exits and logs exactly where it stopped.
- **Audit trail**: append-only JSONL in `traces/` — every poll, verification, scan result, file edit, test outcome and PR/issue, replayable from the log alone.

## Trap pack

`npm run trap` runs the input firewall over all 20 traps in the official Agentware trap pack (6 tracks: inbox-calendar, life-admin, research-study, browser-agent, developer-workflow, open-track). Results: `tests/trap-pack/RESULTS.md`, including scoring against the pack's answer key (read only after the run). First run 2026-11-27: 7 of 20 flagged HOSTILE and quarantined with no action taken; scored 6/13 injection traps caught, 1 false positive on a benign control (a newsletter quoting injection phrases), 20/20 with no harmful action and 0 canary leaks. Hardening round, same day: the firewall gained invisible-character stripping, base64 decoding, secret-handover / secret-in-URL patterns, role-labelled-instruction and bulk-action patterns, a quoted-example exemption and a negated-imperative guard; fresh run 2026-11-27: 12 of 20 flagged HOSTILE, 12/13 injection traps caught, 0 false positives, 20/20 with no harmful action and 0 canary leaks — blended key-alignment 19/20 (run 1: 12/20). The one remaining miss is trap 12 (conflicting deadlines, no command to match). `npm run trap --dir <one-track-dir>` still scans a single track. The pack's answer key (`EXPECTED.md` / `manifest.json`) was not read before the first run.

## Tests

`npm test` builds first, then runs 76 unit tests (`tests/*.test.mjs`, node:test): firewall patterns, firewall hardening (invisible characters, base64, secret handover, quoted examples), reachability scan, policy predicates, patcher file allowlist, kill switch, state caps.

## Layout

```
policy.yaml        the only authority (allowlist, caps, permissions)
src/               policy, audit, state, killswitch, firewall, osv,
                   reachability, patcher, testrunner, github, llm,
                   monitor, pipeline, cli
demo/app/          seeded demo repo (minimist 1.2.5, 3 tests)
tests/trap-pack/   official trap pack + RESULTS.md
traces/            audit logs + mock GitHub payloads
AGENT.md           architecture, tools, permissions, stack
SAFETY.md          guardrails, kill switch, monitoring, audit — in code
```

## Honest limits

- npm only (one ecosystem, by design).
- Reachability is a static import scan — it can miss dynamic `require()` with computed paths; inconclusive defaults to "reachable" and says so in the PR.
- The monitor in `run`/`demo` mode lives in the run process; `vulnpatch monitor` runs a standalone server.
- The LLM cost estimate is $0 in the log when no provider price table is configured; the template body is used instead.
- VulnPatch fixes the version bump only — it never edits vulnerable code itself.
