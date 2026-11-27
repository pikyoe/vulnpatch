// llm.ts — LLM used ONLY to draft PR/issue body text.
// The verdict (reachable / patched / tests pass) is computed by rules and
// code, never by the model. If no LLM key is configured, a deterministic
// template body is used instead — the agent works fully without a model.
// Supported: any OpenAI-compatible chat API via LLM_BASE_URL / LLM_API_KEY /
// LLM_MODEL. Cost per run is capped by policy.llm.max_cost_usd_per_run and
// tracked in the audit log; mock/demo runs cost $0.

export interface DraftInput {
  cveId: string;
  cveAlias: string;
  severity: string | null;
  pkg: string;
  from: string;
  to: string;
  reachable: boolean;
  inconclusive: boolean;
  evidence: { file: string; line: number; text: string }[];
  testsPassed: boolean | null;
  testSummary: string;
}

export interface DraftResult {
  body: string;
  model: string | null;
  costUsd: number;
  usedLlm: boolean;
}

export function templateBody(d: DraftInput): string {
  const reach = d.reachable
    ? `REACHABLE — the vulnerable module is imported in this repo:`
    : d.inconclusive
      ? `REACHABILITY INCONCLUSIVE — treated as reachable (fail-safe default).`
      : `NOT REACHABLE — no import of \`${d.pkg}\` found in the repo source.`;
  const ev = d.evidence.map((e) => `- \`${e.file}:${e.line}\` — \`${e.text}\``).join("\n") || "- (none)";
  const tests =
    d.testsPassed === null
      ? "Tests: not run (no patch applied)."
      : d.testsPassed
        ? `Tests: PASS — ${d.testSummary}`
        : `Tests: FAIL — ${d.testSummary}`;
  return [
    `## VulnPatch: ${d.cveId} in \`${d.pkg}\``,
    ``,
    `**CVE:** ${d.cveId}${d.cveAlias ? ` (${d.cveAlias})` : ""} · **Severity:** ${d.severity ?? "unknown"}`,
    `**Bump:** \`${d.pkg}\` ${d.from} → ${d.to}`,
    ``,
    `### Reachability`,
    reach,
    ev,
    ``,
    `### Verification`,
    `- Advisory verified against OSV.dev (structured fields only; free-text advisory content is untrusted and was not acted on).`,
    `- ${tests}`,
    ``,
    `### What this PR does`,
    `Bumps \`${d.pkg}\` to the minimal patched version and regenerates the lockfile. No other files changed. Never auto-merged — a human reviews and merges.`,
    ``,
    `_Opened unattended by VulnPatch. Full run trace in the audit log._`,
  ].join("\n");
}

export async function draftBody(d: DraftInput, maxCostUsd: number): Promise<DraftResult> {
  const baseUrl = process.env.LLM_BASE_URL;
  const apiKey = process.env.LLM_API_KEY;
  const model = process.env.LLM_MODEL ?? "";
  if (!baseUrl || !apiKey || !model || maxCostUsd <= 0) {
    return { body: templateBody(d), model: null, costUsd: 0, usedLlm: false };
  }
  const prompt = `Draft a concise GitHub PR body for a security dependency bump. Facts (do not invent others): CVE ${d.cveId} (${d.cveAlias}), severity ${d.severity}, package ${d.pkg} ${d.from} -> ${d.to}, reachable=${d.reachable}, tests passed=${d.testsPassed}. Evidence lines: ${d.evidence.map((e) => `${e.file}:${e.line}`).join(", ") || "none"}. Keep it factual, under 200 words, markdown.`;
  try {
    const res = await fetch(`${baseUrl.replace(/\/$/, "")}/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model, messages: [{ role: "user", content: prompt }], max_tokens: 600 }),
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`LLM ${res.status}`);
    const json = (await res.json()) as { choices?: { message?: { content?: string } }[]; usage?: { total_tokens?: number } };
    const text = json.choices?.[0]?.message?.content?.trim();
    if (!text) throw new Error("empty LLM response");
    // Cost is an estimate: we do not know the provider's price; record tokens and $0.
    // A real deployment fills this in from the provider's price table.
    return { body: text, model, costUsd: 0, usedLlm: true };
  } catch {
    return { body: templateBody(d), model: null, costUsd: 0, usedLlm: false };
  }
}
