---
name: dupe-radar
description: Pre-check whether a bug bounty finding is already known before spending validation hours or filing a report. Scores duplicate risk (HIGH, MEDIUM, LOW) from GitHub advisories, known-issue lists, your own notes, and disclosed-report corpora, using the bundled dupe_check.py tool.
---

# Dupe Radar: pre-check whether a finding is already known

## Purpose

Duplicates are the silent bounty killer: reports closed as duplicates of old advisories, findings that turn out to be documented design, hours of validation spent on a mechanism that was published months ago. Dupe Radar checks, **before** deep validation and **before** reporting, whether the same mechanism is already published, vendor-documented, or already sitting in your own notes.

Tool: `dupe_check.py` (bundled in this folder; Python 3, standard library only). Without a token it uses the unauthenticated GitHub API; set `GITHUB_TOKEN` or `GH_TOKEN` in the environment for authenticated limits and wider advisory access. Never hardcode a token. Reports are saved as Markdown next to where you run it (point the tool at a reports folder of your choice via your working directory convention).

## When to run (mandatory)

1. **Before deep validation of any new seed**: right after the hypothesis is written, before building a PoC. A HIGH verdict here saves the whole validation budget.
2. **As step 0 of the pre-report gate**: rerun with the final report's keywords before any submission, alongside your false-positive check and pre-report gate. A finding that turned HIGH since the seed check does not ship.

## Commands

Repo-backed target (contract, library, code):

```bash
python3 dupe_check.py \
  --target mytarget --repo owner/project \
  --keywords "range slicing" \
  --workspace ./hunt/mytarget
```

Web/API target (no repo):

```bash
python3 dupe_check.py \
  --target mytarget --keywords "graphql authorization" \
  --workspace ./hunt/mytarget
```

Package or dependency finding:

```bash
python3 dupe_check.py \
  --target lodash --ecosystem npm --package lodash \
  --keywords "prototype pollution"
```

Keywords are the finding's mechanism words (component plus flaw), 2 to 5 tokens. Generic single words ("range", "authorization") are weak; always pair the component and mechanism terms of the actual seed.

## What it checks

- GitHub advisories published by the repo (`--repo`). Known limitation: GitHub returns 404 for repo advisory lists to unauthenticated callers on most repos; the source is then marked FAILED in the report and the remaining sources still run. Do not treat FAILED as "no advisories exist". Some vendors never publish via the repo advisory endpoint at all, even to authenticated callers; that is a vendor publishing choice, not a tool failure.
- GitHub global advisory database (`--package`/`--ecosystem`, or a recent-100 keyword scan). Keyword matches against *other products* are listed but never scored; only advisories affecting the target's own package count.
- Local grep: every `known-issues*` file in your hunt tree, your lessons file, the target workspace (`--workspace`), and any disclosed-reports corpora you keep locally.
- Published audit reports (manual): before building the PoC, grep the target's published audit reports for the mechanism. Audits are often PDFs on CDNs that search engines barely index. A published audit describing the exact issue means it is known, full stop.

## Reading the verdict

The report ends with `DUPE-RISK: HIGH|MEDIUM|LOW` plus the top matching items (title plus link or id):

- **HIGH**: the same mechanism is already published (an advisory with strong keyword or phrase overlap), listed in the vendor's known issues, or affects the target's own package. **Rule: drop or deprioritize the seed.** Continue only if the new finding demonstrably differs in mechanism or impact (different root cause, different affected component, materially larger impact), and write that difference down in the pass file.
- **MEDIUM**: the same component or bug class is mentioned somewhere (your own earlier passes, a disclosed report of the same class, the package has other advisories). Proceed, but sharpen the dedupe section of the gate: what exactly is new here?
- **LOW**: no meaningful overlap in the checked sources. Proceed as normal. LOW is not a guarantee; it means "not found in these sources", and a FAILED source (see above) weakens it.

## Bookkeeping

Record the verdict in the target's pass file for that run, e.g. `Dupe-radar (seed #07): MEDIUM, <top item>`. A seed may not move to CONFIRMED or submitted status without a recorded dupe-radar verdict from both mandatory checkpoints (seed stage and pre-report stage).

## Duplicate hard gate: 3-state classification, verdict-first

Run this gate BEFORE any report is drafted, in addition to the two mandatory checkpoints above.

- Compare the candidate's ROOT CAUSE (the underlying flaw, not the surface symptom or the affected function name) against every prior source: published audit reports, known-issue lists, public disclosures, GitHub issues, the program's own prior findings, and your own submitted reports. The program's known-issues list and published audits are the FIRST source checked, not the last.
- Classify the result into exactly one of three states and state it in the pass file:
  - **Same root cause found**: the gate FAILS. Stop. Do not draft, do not build a PoC, do not polish.
  - **Surface unknowable**: the program forbids public disclosure or publishes no disclosed-reports or known-issues list, so absence of evidence proves nothing. State the risk as **OPEN**, never as "clean" or "no duplicates found". (A FAILED source in the tool report weakens a LOW the same way: record it as OPEN, not clean.)
  - **Root cause confirmed new**: the sources above were actually read and none covers this root cause. Only now does drafting begin.
- **Verdict-first presentation:** when the gate fails, the first line to the reviewer is the verdict in plain words, "Confirmed duplicate, do not submit", followed by one line of evidence (which audit or report, which root cause). Never bury a duplicate risk inside a long verification document. If the reviewer still orders the submission after seeing the headline, submit on their order, but the risk line stays as line 1 of the presentation, and the report body itself states the overlap honestly.
- **One root cause = one report.** Variants, rewordings, and sibling functions are never separate reports; if the one report is a duplicate, three copies are three duplicates.
- **Evidence first, in the first submission:** live proof results and real PoC output belong in the original report body. Nothing essential is held back for a reply or a second message. A Low with a weak presentation gets marked as spam; a Low is filed only with the strongest evidence pack you can build, or not filed at all.
- **Scope and paid-impact-class verified on the live program and submit path** before work starts; an out-of-scope or unpaid-class finding is dropped at the gate, however real it is.
- A finding killed by this gate is logged with its root cause, so the same root cause is never re-presented as new work later.

*The hard-gate discipline was folded from rjrajput-web3/bughunter-skills, `duplicate-hard-gate` (read in full, adapted; the source skill itself is not installed, and its referenced checker is one input, never the whole check).*
