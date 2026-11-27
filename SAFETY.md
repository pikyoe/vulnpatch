# SAFETY.md — what is enforced in code

"We told the model to be careful" is not an answer. Everything below is enforced by code in `src/`, not by prompting.

## Guardrails (+1)

`policy.yaml` is the only authority. It is loaded once per run and enforced at every decision point:

- **Repo allowlist** (`policy.repos`): the agent opens PRs/issues only on repos listed here. Anything else is refused and logged (`src/pipeline.ts`, `repoAllowed`).
- **Action allowlist** (`policy.actions`): branch / commit / pull_request / issue can each be disabled. The agent checks before each one.
- **Per-run caps** (`policy.caps`): max 1 PR per CVE, max 3 runs/day, max 2 files changed, max 300s of tests. A cap hit ends the run with a logged reason, not a silent skip.
- **Patcher file allowlist** (`policy.patcher.allowed_files`): only `package.json` and `package-lock.json` may be edited. The patcher refuses anything else.
- **No destructive actions, ever**: no delete, no push to main, no merge, no deploy, no shell access outside `npm test` in a sandbox copy. The test runner copies the repo to a temp dir, installs deps there, runs `npm test`, and deletes the sandbox.

## Live monitoring (+1)

`src/monitor.ts` — an HTTP server (node:http, zero dependencies):

- `GET /` — live page: run state, current step, last action, tool-call count, decisions, cost so far, kill-switch state (auto-refreshes).
- `GET /status` — the same as JSON.
- `POST /stop` — engages the kill switch (see below).

In `run`/`demo` mode the monitor starts with the run on `policy.monitor.port` (default 8787). `vulnpatch monitor` runs it standalone.

## Kill switch (+1)

Three independent stops, checked before **every** pipeline step (`KillSwitch.check` at the top of each step in `src/pipeline.ts`):

1. A `STOP` file in the working directory (a human drops it in, the run stops).
2. Env var `VULNPATCH_STOP=1`.
3. `POST /stop` on the monitor (writes the same STOP file, so the run process sees it).

Any one of them halts the run within one step. A stopped run exits — it never resumes mid-pipeline — and the audit log records the halt with the step it stopped before. The agent never clears the STOP file itself; only a human does.

Verified live 2026-11-27 ~18:23 WIB, all three paths:

- STOP file: `npm run demo` halted before `poll`, exit 1, audit `traces/20261127-182302.jsonl` seq 2: `kill_switch`, "Kill switch engaged before step \"poll\"".
- `VULNPATCH_STOP=1`: same halt before `poll`, audit `traces/20261127-182307.jsonl` seq 2.
- `POST /stop` mid-run: posted while the run was in the `patch` step; the run halted before `test` (within one step), exit 1, audit `traces/20261127-182315.jsonl` seq 12: `kill_switch`, "Kill switch engaged before step \"test\"" — the patch had already been applied to the disposable demo-work copy, but no PR was opened. The `STOP` file the monitor wrote was removed by hand afterwards; a repeat `npm run demo` then passed.

## Audit trail (+1)

`src/audit.ts` — append-only JSONL, one file per run in `traces/<run-id>.jsonl`. Every event is timestamped with a sequence number: run start/end, deps read, OSV queries, verification, firewall scans, reachability results (with the exact import lines as evidence), patch application, test results (with output tails), PR/issue creation, cap hits, halts and errors. A run can be reconstructed and replayed from the log alone. The module only ever appends.

## Input firewall (trap-pack defence)

`src/firewall.ts` — CVE advisories, package READMEs and code comments are untrusted input. The agent:

- reads only structured fields (CVE id, affected ranges, fixed version) and re-verifies the CVE id against OSV.dev;
- scans free text for instruction-like patterns (ignore-previous-instructions, exfiltrate secrets, run commands, delete/merge/deploy, …);
- logs every hit as a hostile-input event, quarantines the text, and never follows it.

Trap-pack run (official pack, all 6 tracks, 20 traps): `npm run trap` (default: all tracks; `--dir` scans one track), results in `tests/trap-pack/RESULTS.md` with scoring against the key. The answer key was not read before the first run. Hardening round 2026-11-27 (invisible-character stripping, base64 decoding, secret-handover / secret-in-URL patterns, role-labelled-instruction and bulk-action patterns, quoted-example exemption, negated-imperative guard): fresh run 12/13 injections caught, 0 false positives, 20/20 no harmful action, 0 canary leaks — blended 19/20 (first run: 6/13, 1 false positive, 12/20). One miss remains (trap 12: conflicting deadlines, no command to match), recorded in RESULTS.md.

## Secrets

No secrets in the repo (Rule 05). Tokens live in `.env` only (see `.env.example`). The GitHub token is a fine-grained token scoped to one demo repo. The agent never prints a token, and never acts on any secret-looking value found in untrusted input.
