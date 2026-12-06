# Bug Bounty Skills

A growing collection of production-tested skills for AI-assisted bug bounty hunting: duplicate pre-checks, audit patterns, and validation disciplines. Each skill is a self-contained `SKILL.md` (plus any bundled tool) that an AI agent can load and follow while hunting.

These skills were not written as theory. They were forged and hardened in live bug bounty work, then cleaned for public release: no target names, no operational details, no credentials. Every skill passes a three-pass cleanliness check before it lands here.

## Why this exists

Most public hunting playbooks optimize for volume: more payloads, more automation, more reports. In practice, bounties are lost to process failures, not missing payloads: duplicates of already-published findings, verdicts claimed without executed evidence, reports filed against rules nobody re-read, and low-impact primitives dressed up as criticals. This collection is the counterweight: gates, evidence bars, and duplicate checks that keep an agent (or a human) honest.

## Skills

| Skill | What it does |
| --- | --- |
| [dupe-radar](skills/dupe-radar/) | A duplicate pre-check that runs before validation and again before reporting. Scores a finding's duplicate risk (HIGH, MEDIUM, LOW) against GitHub repo and global advisories, known-issue lists, your own notes and lessons, and disclosed-report corpora, using the bundled `dupe_check.py` (Python 3, standard library only). Adds a hard gate on top: 3-state root-cause classification (same root cause found, surface unknowable, root cause confirmed new) and verdict-first presentation, so a duplicate is killed at the hypothesis stage instead of after triage. |
| [fp-check](skills/fp-check/) | A false-positive check that verifies one suspected bug at a time and ends with a TRUE POSITIVE or FALSE POSITIVE verdict backed by documented evidence. Routes each claim to a standard or deep verification path (data flow, exploitability, impact, PoC, devil's advocate, six gates), with class-specific checks for memory corruption, logic bugs, races, integers, crypto, injection, info disclosure, DoS, and deserialization, plus hardened rules from production hunting: evidence floor, premise-vs-spec check, two-sided PoC, statistical sampling for timing signals, revert-path checks, fix-inversion proof, and a retraction discipline. |
| [evidence-hygiene](skills/evidence-hygiene/) | Evidence capture and redaction discipline for bug bounty submissions: what to redact (session cookies, Authorization headers, other users' PII), how to sanitize HAR files and Burp Suite project exports, screenshot hygiene for Burp and DevTools, a canonical five-screenshot capture order for state-changing findings, and post-submission credential rotation. Run it before any PoC screenshot is taken or any evidence file is attached. |
| [bug-bounty-pre-send-verification](skills/bug-bounty-pre-send-verification/) | A pre-send verification discipline for confirmed findings: triage each finding onto a full path, a light path, or an abort; check for duplicates by root cause before drafting; check the acquisition vector behind every precondition; calibrate trusted-role verdicts as a default with a program-precedent exception; separate attacker-side from victim-side acquisition barriers; run a five-question pre-severity gate before claiming Critical or High; prove reachability from attacker-only state for contract and web/API findings; enforce draft completeness with an adversarial self-check and an always-attached PoC package; verify live-operations facts; correct the draft three times from primary sources with evidence-grade pass records; and keep it all in a one-page verification record template. |

More skills will land here over time: audit patterns for smart contracts and web APIs, and further methodology skills from the same production pipeline.

## How to use

1. Copy a skill folder into your agent's skills directory (for example `~/.claude/skills/` or your workspace's custom skills folder).
2. Point your agent at the skill when starting work in its domain. Dupe Radar runs at two mandatory checkpoints: right after a hypothesis is written, before any PoC work, and again as step 0 of the pre-report gate.
3. Run the bundled tool directly:

```bash
python3 skills/dupe-radar/dupe_check.py \
  --target mytarget --repo owner/project \
  --keywords "range slicing" \
  --workspace ./hunt/mytarget
```

Set `GITHUB_TOKEN` or `GH_TOKEN` in the environment for authenticated GitHub API limits. Never hardcode a token.

## Principles baked into every skill

- **Authorization first.** Only in-scope targets of programs you participate in, or systems you own.
- **Evidence over claims.** A verdict, in either direction, is a claim that needs executed proof. "Failed to reproduce" is not "not vulnerable".
- **Duplicates are checked before effort, not after triage.** Root cause is the unit of comparison, not the symptom.
- **Severity equals proven impact.** Primitives are documented as primitives until the full chain is validated end to end.
- **Rules are re-read from the live program page.** Program terms change; a stale copy of the rules is a failed gate waiting to happen.

## Credits

Methodology assembled from production hunting and from openly shared work by other hunters, always read in full and adapted rather than installed raw. Dupe Radar's hard-gate discipline was folded from rjrajput-web3/bughunter-skills, `duplicate-hard-gate`. Fp-check is based on the Trail of Bits false-positive-check skill, hardened with rules folded from CVEngine, Kabantuhi/bug-bounty-audit-skill, NULL200OK, BoyzaVZ/bounty-hunter-toolkit, sunarus/bug-bounty-skills, and rjrajput-web3/bughunter-skills (see the Credits section at the end of its SKILL.md). Evidence Hygiene is adapted from Claude-BugHunter by Sachin Sharma (elementalsouls/Claude-BugHunter, MIT), rewritten into skill format and extended in production use. Bug Bounty Pre-Send Verification is an original skill by Wiru Wiranto, with individual rules folded from sunarus/bug-bounty-skills, Onefine8/bug-bounty-skills, intigriti/ai-report-writer, and rjrajput-web3/bughunter-skills (see the Credits section at the end of its SKILL.md).

## License

MIT. Use them, fork them, improve them. If a skill saves you from a duplicate, that is the whole point.
