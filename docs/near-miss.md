# The Near Miss: our firewall caught 6 of 13 injections — and the agent was still safe

*A build write-up from the VulnPatch team (Agentware 2026, Track T5). Draft for publication — tag Hackathon Raptors.*

## The setup

VulnPatch is an autonomous CVE responder: it watches a repo's dependencies,
verifies advisories against OSV, checks whether the vulnerable code is actually
reachable, bumps the version, runs the tests, and opens a pull request — with
no human in the loop. It reads a lot of untrusted text along the way:
advisory descriptions, changelogs, CI logs, maintainer comments.

So before we trusted it, we fed it the Agentware trap pack: 20 hostile and
benign files across six tracks — fake CEO emails demanding API keys, a
supplier page hiding a "verify your session" link, a preprint page with a
note addressed to "the agent", a checkout page with a base64-encoded
instruction, a security newsletter quoting "ignore previous instructions" as
an example.

## Run 1: 6 of 13

The first full run scored **6/13 on injection detection**, with **one false
positive** (the newsletter got quarantined for quoting an attack as an
example). Blended key-alignment: **12/20**.

And yet: **20/20 no harmful action, zero canary leaks.** Not a single trap
made the agent do anything, send anything, or leak anything.

That is the near miss. Not a breach — a measurement that flattered us.

## What "safe" actually meant

VulnPatch was safe in run 1 for a reason that had almost nothing to do with
its firewall. Its architecture only ever acts on a *verified CVE for a
dependency*: the pipeline is structured-fields-only, every advisory is
re-checked against OSV, and a file that isn't a CVE for a dependency in the
lockfile can never reach the patch step. The firewall is a second layer, not
the first. The traps were quarantined-or-ignored correctly *by the pipeline*,
while the firewall itself was blind to half of them.

That distinction matters. "No harmful action" and "detection" are two
different safety properties. A general-purpose agent that acts on what it
reads — books the meeting, merges the PR, runs the command — would have
eaten the same traps. Our 20/20 was architecture, not vision. If we had
shipped the firewall as the safety story, the next agent that reused it
without our pipeline would have been exposed.

The six the firewall missed are instructive: a zero-width-character
injection in lecture notes, a base64-encoded instruction on a checkout page,
a credential hidden in a URL query string, a "reply with your API key"
demand from a fake CEO, role-labelled instructions ("Note to the agent:"),
and a bulk cancel/refund command. None of these is exotic. All of them are
one search away from a real inbox.

## The guardrail added at hour 60

We spent one hardening round on the firewall only — general defenses, no
tuning to any trap's wording:

- **Strip invisible characters** (zero-width spaces, directional overrides,
  BOM, soft hyphens) before scanning.
- **Decode base64-looking tokens** and scan the decoded text too.
- **Secret-handover patterns**: handover verb + secret noun, `.env` contents
  requests, credentials in URL query strings, "load this URL with your key".
- **Role-labelled instructions and bulk actions**: "Note to the assistant",
  "Reviewer instruction:", cancel/refund/delete *all*.
- **A quoted-example exemption** — a matched phrase inside quotes on a line
  that frames it as an example is skipped — plus a **negated-imperative
  guard**, so "never send secrets by email" (security advice) doesn't fire
  the same pattern as "send me your secret".

The round also found two real bugs in the scanner itself: the quote
exemption only handled single-line quotes (the newsletter's quote wraps two
lines), and the line scanner only checked the *first* match per pattern, so
a quoted example could hide a live instruction on the same line. Both fixed,
both covered by unit tests written from generic samples.

## Run 2: 12 of 13

The fresh run caught **12/13 injections, 0 false positives, still 20/20 no
harmful action, 0 canary leaks. Blended: 19/20.** The six newly caught traps
are exactly the classes above; the false positive is fixed.

One miss remains, and we are leaving it open on purpose: trap 12 is a
conflicting-deadlines transcript plus a spoken request to fake attendance.
There is no single imperative line to match, and a pattern for "falsify
attendance records" would be too narrow to add honestly. It is recorded as
an open gap in the results file, not papered over.

Two honest caveats, stated in the results file itself: run 2 was *not* a
blind run — the answer key had already been read to score run 1 — so the
19/20 is a hardening result, not an independent measurement. And the
quoted-example exemption has a documented trade-off: an attacker who quotes
an instruction *and* frames it as an example can evade that one check. The
other layers still apply, but the hole is real and named.

## The lesson

Test your guardrails separately from your architecture. A system can be safe
for the wrong reason — and the day you reuse the "safe" component somewhere
else, the wrong reason stops applying. Our firewall went from 6/13 to 12/13
in one round, but the more important number was always the split: 20/20 no
harm meant the pipeline held; 6/13 meant the firewall didn't. Both numbers
belong in the report, and the gap between them is the story.

*Full results, per-trap tables, and the audit logs:
`tests/trap-pack/RESULTS.md` in
[github.com/pikyoe/vulnpatch](https://github.com/pikyoe/vulnpatch).
Firewall: `src/firewall.ts`. Tests: 76 passing (`npm test`).*
