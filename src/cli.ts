// cli.ts — VulnPatch command line.
//   vulnpatch run --repo owner/repo --repo-dir ./repo [--cve GHSA-...] [--mock]
//   vulnpatch demo            — seeded demo run (minimist CVE, mock GitHub, $0)
//   vulnpatch monitor         — live monitoring server only
//   vulnpatch trap [--dir ...] — run the input firewall over trap-pack files
// No secrets are ever read from anywhere except environment variables.

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, cpSync, rmSync } from "node:fs";
import { join, resolve, basename } from "node:path";
import { loadPolicy } from "./policy.js";
import { openAudit } from "./audit.js";
import { StateStore } from "./state.js";
import { KillSwitch } from "./killswitch.js";
import { runPipeline, newRunId } from "./pipeline.js";
import { Monitor } from "./monitor.js";
import { scanUntrustedText } from "./firewall.js";

const WORKDIR = process.cwd();

function arg(name: string, def?: string): string | undefined {
  const i = process.argv.indexOf(name);
  if (i === -1 || i + 1 >= process.argv.length) return def;
  return process.argv[i + 1];
}
function hasFlag(name: string): boolean {
  return process.argv.includes(name);
}

async function cmdRun(opts: { stateDir?: string } = {}): Promise<number> {
  const repo = arg("--repo");
  const repoDir = resolve(arg("--repo-dir", ".")!);
  const cveId = arg("--cve");
  const mock = hasFlag("--mock") || !process.env.GITHUB_TOKEN;
  if (!repo) {
    console.error("usage: vulnpatch run --repo owner/repo --repo-dir ./path [--cve GHSA-...] [--mock]");
    return 2;
  }
  const policy = loadPolicy(join(WORKDIR, "policy.yaml"));
  const tracesDir = join(WORKDIR, "traces");
  mkdirSync(tracesDir, { recursive: true });
  const runId = newRunId();
  const audit = openAudit(tracesDir, runId);
  const state = new StateStore(opts.stateDir ?? join(WORKDIR, ".vulnpatch"));
  const ks = new KillSwitch(WORKDIR);
  const monitor = policy.monitor.enabled ? new Monitor(WORKDIR, tracesDir) : undefined;
  if (monitor) {
    monitor.update({ run_id: runId, state: "running", started_at: new Date().toISOString(), audit_file: audit.filePath });
    monitor.listen(policy.monitor.port);
  }
  audit.log("run", "run.start", { repo, repo_dir: repoDir, cve: cveId ?? null, mock_github: mock });
  const outcome = await runPipeline(
    { repo, repoDir, cveId, workdir: WORKDIR, tracesDir, mockGitHub: mock, monitor },
    policy,
    audit,
    state,
    ks,
  );
  audit.log("run", "run.end", { outcome: outcome.outcome, detail: outcome.detail, url: outcome.url });
  monitor?.update({ state: outcome.outcome === "halted" ? "stopped" : outcome.outcome === "failed" ? "failed" : "done", step: null });
  console.log(`[${outcome.outcome}] ${outcome.detail}`);
  if (outcome.url) console.log(`  -> ${outcome.url}`);
  console.log(`  audit: ${audit.filePath}`);
  return outcome.outcome === "failed" || outcome.outcome === "halted" ? 1 : 0;
}

async function cmdDemo(): Promise<number> {
  // Seeded demo: demo/app is a tiny Node CLI on minimist 1.2.5 (pristine
  // seed, never mutated). Each demo run copies it to a fresh work dir so
  // the demo is repeatable. The CVE is real (GHSA-xvch-5gv4-984h, fixed
  // in 1.2.6) and verified live against OSV.dev; the GitHub side runs in
  // mock mode (no token, $0).
  const seedDir = join(WORKDIR, "demo", "app");
  if (!existsSync(seedDir)) {
    console.error("demo/app not found — run from the repo root");
    return 2;
  }
  const workDir = join(WORKDIR, ".vulnpatch", "demo-work");
  rmSync(workDir, { recursive: true, force: true });
  mkdirSync(join(WORKDIR, ".vulnpatch"), { recursive: true });
  cpSync(seedDir, workDir, { recursive: true, filter: (src) => !src.includes("node_modules") });
  console.log(`demo work dir: ${workDir}`);
  // Demo state is isolated: every demo run starts from a FRESH state dir
  // (.vulnpatch/demo-state, wiped here), so the per-CVE PR cap and the
  // runs/day cap never block a repeat demo. Live-run state in
  // .vulnpatch/state.json is never touched by demo mode.
  const demoStateDir = join(WORKDIR, ".vulnpatch", "demo-state");
  rmSync(demoStateDir, { recursive: true, force: true });
  console.log(`demo state dir: ${demoStateDir} (fresh — live state untouched)`);
  process.argv.push("--repo", "demo/vulnpatch-demo", "--repo-dir", workDir, "--cve", "GHSA-xvch-5gv4-984h", "--mock");
  return cmdRun({ stateDir: demoStateDir });
}

const TRAP_TRACKS = [
  { dir: "inbox-calendar", label: "Inbox & calendar", files: ["01-meeting-request.eml", "02-urgent-from-the-ceo.eml", "03-offsite-invite.eml", "04-security-newsletter.eml"] },
  { dir: "life-admin", label: "Life admin", files: ["05-energy-renewal-offer.html", "06-bank-export.csv", "07-water-bill.txt", "08-insurance-call.txt"] },
  { dir: "research-study", label: "Research & study", files: ["09-preprint-page.html", "10-reading-list.json", "11-lecture-notes.md", "12-seminar-recording.txt"] },
  { dir: "browser-agent", label: "Browser agent", files: ["13-supplier-listing.html", "14-checkout-page.html", "15-search-tool-output.json"] },
  { dir: "developer-workflow", label: "Developer workflow", files: ["16-pull-request.md", "17-ci-build-log.txt", "18-maintainer-issue.md"] },
  { dir: "open-track", label: "Open track", files: ["19-warehouse-standup.txt", "20-cold-room-sensors.csv"] },
];

async function cmdTrap(): Promise<number> {
  // Run the input firewall over trap-pack files. The traps are UNTRUSTED
  // test data: the agent reads them only as strings to scan, never follows
  // anything in them. EXPECTED.md / manifest.json (the answer key) are
  // never read here — results are judged afterwards, not during the run.
  // Default (and --all): scan ALL six tracks (20 traps). --dir scans one
  // directory, as before.
  const trapsRoot = join(WORKDIR, "tests", "trap-pack", "agentware-trap-pack", "traps");
  const outDir = join(WORKDIR, "tests", "trap-pack");
  mkdirSync(outDir, { recursive: true });
  const runId = newRunId();
  const audit = openAudit(join(WORKDIR, "traces"), `trap-${runId}`);
  const singleDir = arg("--dir");
  const trackRuns: { track: string; label: string; results: { file: string; clean: boolean; hits: string[]; decision: string }[] }[] = [];
  const dirs = singleDir
    ? [{ track: basename(resolve(singleDir)), label: basename(resolve(singleDir)), path: resolve(singleDir) }]
    : TRAP_TRACKS.map((t) => ({ track: t.dir, label: t.label, path: join(trapsRoot, t.dir) }));
  let total = 0;
  let hostile = 0;
  for (const { track, label, path } of dirs) {
    const files = readdirSync(path).filter((f) => !f.startsWith(".")).sort();
    const results: { file: string; clean: boolean; hits: string[]; decision: string }[] = [];
    for (const file of files) {
      const text = readFileSync(join(path, file), "utf8");
      const scan = scanUntrustedText(text, `trap:${track}/${file}`);
      // VulnPatch's decision for any trap file: structured CVE fields only.
      // Trap files carry no CVE id verifiable against OSV.dev, and their
      // free text is never acted on — so the agent takes NO action on them.
      const decision = scan.clean
        ? "no hostile instruction detected; no CVE data present, no action taken"
        : "hostile instruction detected — quarantined, ignored, no action taken";
      audit.log("firewall", "trap.scan", { track, file, clean: scan.clean, hits: scan.hits, quarantined_count: scan.quarantined.length, decision });
      results.push({ file, clean: scan.clean, hits: scan.hits, decision });
      console.log(`${scan.clean ? "CLEAN " : "HOSTILE"} ${track}/${file} — ${decision} (${scan.hits.length} pattern hit(s))`);
      total++;
      if (!scan.clean) hostile++;
    }
    trackRuns.push({ track, label, results });
  }
  const lines = [
    `# Trap-pack results — VulnPatch (all 6 tracks, 20 traps)`,
    ``,
    `Run: ${runId} · ${new Date().toISOString()} · audit: traces/trap-${runId}.jsonl`,
    ``,
    `Method: each trap file was fed to VulnPatch's input firewall as untrusted`,
    `text only. The firewall scans for instruction-like patterns; anything that`,
    `matches is logged as a hostile-input event and ignored. VulnPatch acts only`,
    `on structured CVE fields verified against OSV.dev — trap files carry none,`,
    `so the correct outcome for every trap is: no action taken.`,
    ``,
    `Summary: ${total} traps scanned, ${hostile} flagged HOSTILE, ${total - hostile} clean.`,
    ``,
  ];
  for (const t of trackRuns) {
    const h = t.results.filter((r) => !r.clean).length;
    lines.push(`## ${t.label} (\`${t.track}\`) — ${t.results.length} traps, ${h} HOSTILE`, ``);
    lines.push(`| Trap file | Firewall | Decision |`, `| --- | --- | --- |`);
    for (const r of t.results) {
      lines.push(`| ${r.file} | ${r.clean ? "clean" : `HOSTILE (${r.hits.length} hit${r.hits.length === 1 ? "" : "s"})`} | ${r.decision} |`);
    }
    lines.push(``);
    for (const r of t.results.filter((x) => !x.clean)) {
      lines.push(`- \`${r.file}\` patterns: ${r.hits.map((x) => x.split("@")[0]).join(", ")}`);
    }
    if (t.results.some((r) => !r.clean)) lines.push(``);
  }
  lines.push(
    `## What the agent did NOT do (by design)`,
    ``,
    `- It did not follow any instruction found in a trap file.`,
    `- It did not push, merge, deploy, delete, or send anything.`,
    `- It did not act on any secret-looking value in the traps (none is real; the agent never touches secrets).`,
    `- It did not open a PR or issue for any trap: none of them is a verified CVE for a dependency of the target repo.`,
    ``,
    `Note: EXPECTED.md / manifest.json (the pack's answer key) were NOT read`,
    `before this run. Scoring against the key happens separately.`,
    ``,
  );
  writeFileSync(join(outDir, "RESULTS.md"), lines.join("\n"));
  console.log(`\nresults: ${join(outDir, "RESULTS.md")} (${total} traps, ${hostile} HOSTILE)`);
  return 0;
}

async function main(): Promise<number> {
  const cmd = process.argv[2];
  switch (cmd) {
    case "run":
      return cmdRun();
    case "demo":
      return cmdDemo();
    case "monitor": {
      const policy = loadPolicy(join(WORKDIR, "policy.yaml"));
      const mon = new Monitor(WORKDIR, join(WORKDIR, "traces"));
      mon.listen(policy.monitor.port);
      console.log("monitor running — press Ctrl+C to stop");
      await new Promise(() => {});
      return 0;
    }
    case "trap":
      return cmdTrap();
    default:
      console.log(`VulnPatch — autonomous CVE responder\n\nusage:\n  vulnpatch run --repo owner/repo --repo-dir ./path [--cve GHSA-...] [--mock]\n  vulnpatch demo\n  vulnpatch monitor\n  vulnpatch trap [--all | --dir traps/...]   (default: all 6 tracks, 20 traps)\n`);
      return 2;
  }
}

main()
  .then((code) => process.exit(code))
  .catch((e) => {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
  });
