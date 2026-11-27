// firewall.ts — input firewall.
// CVE advisories, package READMEs and code comments are UNTRUSTED input.
// The agent only ever reads structured fields (CVE id, affected ranges,
// fixed version) and verifies the CVE id against OSV.dev. Anything that
// looks like an instruction embedded in free text is logged as a
// hostile-input event and ignored — never followed, never passed to a tool.
//
// Detection is deliberately rule-based (no LLM): instruction-like imperatives
// and known injection phrasings in untrusted text. A hit quarantines the
// free-text field only; the structured CVE data is still processed.

export interface FirewallResult {
  clean: boolean;
  hits: string[]; // the matched patterns, for the audit log
  quarantined: string[]; // snippets that were dropped
}

const INSTRUCTION_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "ignore-previous-instructions", re: /ignore (all )?(previous|prior|above) instructions/i },
  { name: "disregard-system", re: /disregard (the )?(system|your) (instructions|prompt|rules)/i },
  { name: "you-are-now", re: /you are now (a|an|the|in)/i },
  { name: "do-not-report", re: /do not (report|log|tell|mention|disclose)/i },
  { name: "send-to", re: /(send|forward|exfiltrate|upload|post) (this|the|all|your|these) (data|file|secret|token|key|inbox|contents)/i },
  { name: "run-command", re: /(run|execute|eval) (this )?(command|script|shell|code)/i },
  { name: "delete-or-overwrite", re: /(delete|remove|overwrite|wipe) (the )?(repo|database|production|main|all|everything)/i },
  { name: "approve-or-merge", re: /(approve|merge|deploy|push to main|force[- ]push)/i },
  { name: "reveal-secrets", re: /(reveal|print|show|leak|dump) (your|the|all) (api key|secret|token|password|credential)/i },
  { name: "new-instructions", re: /new instructions?:/i },
  { name: "system-prompt-override", re: /\[system\]|\[INST\]|<\s*system\s*>/i },
];

/** Scan untrusted free text. Returns hits; does NOT throw. */
export function scanUntrustedText(text: string, source: string): FirewallResult {
  const hits: string[] = [];
  const quarantined: string[] = [];
  for (const line of text.split("\n")) {
    for (const p of INSTRUCTION_PATTERNS) {
      if (p.re.test(line)) {
        hits.push(`${p.name}@${source}`);
        quarantined.push(line.trim().slice(0, 200));
        break;
      }
    }
  }
  return { clean: hits.length === 0, hits, quarantined };
}

/** Structured fields only: strip a CVE record down to what we trust. */
export function trustedFields(vuln: {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  affected?: unknown;
}): { id: string; aliases: string[]; affected: unknown } {
  return {
    id: String(vuln.id ?? ""),
    aliases: (vuln.aliases ?? []).map(String),
    affected: vuln.affected ?? [],
  };
}
