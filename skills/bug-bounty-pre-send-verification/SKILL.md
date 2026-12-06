---
name: bug-bounty-pre-send-verification
description: "Verify a confirmed bug bounty finding before it is sent: proportional triage (full path, light path, abort), a root-cause duplicate check, the acquisition vector behind every precondition, trusted-role calibration, attacker-side vs victim-side acquisition barriers, a pre-severity gate, reachability from attacker-only state for contract and web/API findings, draft completeness, a live-operations check, three recorded correction passes, and a verification record template. Use after a finding is confirmed and before its report goes out."
---

# Bug Bounty Pre-Send Verification

## Triage: full path, light path, abort

Verification effort should be proportional to what is at stake. Decide the path before anything else in this skill runs, and record the decision.

- Full path: every section below, in order. Mandatory for any Critical or High candidate, and for any finding whose severity is disputed, uncertain, or likely to be argued down by the program.
- Light path: for a Low whose impact is already certain and narrow. Run the duplicate check and the acquisition check, correct the draft in one focused pass (numbers, references, and the severity table only, each checked against the primary sources), attach the PoC package (it stays mandatory on every path), and keep the verification record to a single block.
- Abort: stop and do not send when verification itself kills the finding: the acquisition path fails the gate in "Check the acquisition vector", the reachability verdict comes back "not reachable", or the duplicate check finds the same root cause already known. An aborted finding is a saved report slot, not a failed hunt; record the abort reason and move on.

## Check for duplicates before drafting

Duplicates are the most common way a finished report earns nothing, so check before the draft costs real effort. The dupe-radar skill in this collection is the tool built for this check; run it here, not only at discovery time.

- Search the program's known-issue list, the target's repository and global advisories, disclosed reports for the same program, and your own notes and past submissions.
- Compare by root cause, not by symptom. The unit of comparison is the broken check or invariant: two findings that share a root cause are the same finding even when the endpoint, parameter, or trigger differs.
- The check ends in one of three states, and the state goes in the verification record:
  - Same root cause found: the finding is already known. Do not send (abort, see "Triage" above).
  - Surface unknowable: the sources cannot settle whether the root cause is already known. State that risk explicitly in the record and decide consciously whether the remaining value justifies sending.
  - Root cause confirmed new: proceed to the acquisition check.

## Check the acquisition vector

- Run a false-positive check on the finding first (the fp-check skill in this collection) and run its premise check before anything else.

- Ask how an attacker obtains each precondition before you call a finding CONFIRMED.

- Read the program page and name the acquisition path in your own words, with the primary source that states whether that path is in scope.

- Treat the finding as failed at the gate when a precondition requires a victim to sign something for the attacker or to hand something to the attacker.

- Treat the finding the same way when the acquisition path is phishing or social engineering under the program rules, even when the mechanism itself executed cleanly.

- Record the vector in the verification record as acquisition vector, with the path, the in-scope verdict, and the primary source.

- Do not upgrade a finding on executed proof alone when the acquisition question is unanswered.

## Calibrate trusted-role verdicts

- When the only barrier to exploitation is a single trusted-role key (a keeper or operator EOA), expect a by-design verdict even when the executed proof is complete: state that expectation explicitly in the verification record before sending. As a default calibration, cap the claimed severity at High with the trust caveat rather than Critical. The default is a calibration, not a law: when the program's own published severity matrix, or its past verdicts, pay Critical for compromise of a privileged role, follow the program instead, and record the basis for the exception in the verification record.

- When the finding has a process-honesty facet, where the operator can silently choose or rig the outcome and not just move funds, lead with that facet in the draft; it is the strongest argument a trusted-role finding has.

- Case: a weekly prize-draw protocol was confirmed dynamically in a fork (keeper draw replay plus 5/5 off-chain winner prediction) and still rejected two minutes after sending as by design. The mechanism was real, the proof was complete, and the only barrier was the keeper key.

## Distinguish the two barriers

- Do not merge the trusted-role calibration above with its opposite. A finding can be blocked in two different places, and the two calibrations are not interchangeable.

- Barrier on the attacker side, a trusted-role key (the prize-draw case above): the mechanism is real, and the report may still be sent with the by-design expectation stated and the severity capped as in the section above.

- Barrier on the victim side, an out-of-scope victim action: the precondition can only be obtained by making the victim sign or hand something to the attacker, and the program classifies that acquisition as phishing or social engineering, hence out of scope. This is not a calibration. The finding fails at the gate and is not sent, even when the mechanism was confirmed end-to-end; one signature-gated protocol finding executed 11/11 in testing and was still rejected on exactly this ground. The trusted role was never the barrier there; the victim-side acquisition path was.

- Name which barrier applies in the verification record before the draft is corrected. If both apply, the victim-side barrier decides.

## Run the pre-severity gate before labelling Critical or High

Folded from sunarus/bug-bounty-skills, `triage-validation` (Pre-Severity Gate). Before the words Critical or High appear anywhere in notes or a draft, answer each of these in one concrete line. An unanswerable one means the severity is wrong:

1. Have I validated the FULL chain to attacker-attainable impact, or only one primitive in the middle? "Primitive confirmed at layer N" is not exploitable; a multi-stage chain needs ALL stages validated before the severity matches the chain's top end.
2. What does the attacker walk away with, in one concrete sentence? "Could lead to RCE" is not concrete; that is High at best, often Medium.
3. Have I personally reproduced the full chain end-to-end at least twice? Twice means once during discovery and once for the report PoC, not "I am sure it would work".
4. Is there an inheritance gate, signature check, audience check, or other validation step still gating the chain? If yes, the chain is not Critical; record it as "primitive present" at lower severity until the gate is bypassed.
5. Has the program rejected this severity class before? Many programs cap a class (for example info disclosure with no concrete impact) at Low/Info regardless of data type; read the program scope.

## Prove reachability from attacker-only state (contract findings)

Folded from Onefine8/bug-bounty-skills, `bug-bounty-specialist` ("Prove reachability from attacker-only state"):

- A passing fork simulation is unproven until every state change the proof injected is named: list each injected balance, account, storage slot, and code change beside the step that needed it.
- Any step that only works because of injected state is UNREACHABLE until replaced with a step the attacker can perform live.
- The final proof starts from a fresh fork at a live block and uses only the attacker wallet plus live state, with no cheatcode that sets a balance, an account, or storage for the victim or the target. Fund only the attacker wallet, for gas and for capital the attacker can actually obtain, and record the capital's source.
- List every signature, approval, and account creation the sequence needs and name the signer for each. Mark the proof unreachable when a needed signature or approval belongs to the victim, the account owner, or another third party the attacker cannot control.
- Write the verdict in the saved draft file BEFORE queuing or submitting the draft, as `reachable`, `reachable with stated capital`, or `not reachable`, and do not submit a draft marked `not reachable`. Hold sibling drafts that share the same unreachable step and record the same verdict in each of their files. Never raise severity or queue a draft to work around a `not reachable` verdict.
- Split a partly reachable proof into a smaller reachable finding plus a separate held idea, and keep the held idea out of the submission queue.

## Reachability for web and API findings

The attacker-only state test is not contract-specific. For a web or API finding, translate the terms:

- Attacker-only state means an unauthenticated session, or test accounts you own and nothing else. Anything the proof needs beyond that is injected state.
- Injected state means data or privilege planted through access a real attacker does not have: an admin panel, database seeding, a staff-only feature, or another user's real data. A step that only works with injected state is unreachable until it is replaced with a step the attacker can perform live, exactly as with a fork proof.
- IDOR: the target object must belong to a second test account you own, never to a real user. A proof that only works against real users' objects is unproven, and testing it that way is out of bounds.
- SSRF: the internal target must be one a real attacker can actually reach and gain from. A response from an address that only resolves inside your own test setup proves the request left the server, not that an internal service is reachable.
- Auth: judge every session precondition and every required victim interaction with the same acquisition-vector gate as a contract finding. If the victim has to click, log in, or hand something over first, the barrier is victim-side, and the victim-side barrier decides (see "Distinguish the two barriers").

## Draft completeness: adversarial self-check, title and format discipline

- Every draft carries an **Adversarial Self-Check** section (folded from Onefine8, `bug-bounty-specialist`): every plausible objection with a rebuttal, such as "the owner signed it", "the audit already noted this", "duplicate of sibling X", "too contrived". An unanswered objection is a missing section. The draft is also checked complete BEFORE submit, not after: summary, affected contracts/functions, vulnerability details with the numbered attack sequence, quantified impact with honest bounds (what the attack CANNOT do), reproduction as numbered deterministic steps a stranger can follow from zero (the reproduction section IS the PoC: steps, commands, test file, observed result in one place), and a recommendation with the fix and how to verify it.
- **Title format** (folded from intigriti/ai-report-writer): `[<ASSET>] - <Type> - <Endpoint>` on one line, type abbreviated (IDOR, RXSS/SXSS/DXSS, SSRF, CSRF, SQLi, RCE, etc.), endpoint short with path parameters in `<>`, never a full URL or a descriptive sentence, never longer than 90 characters; shorten the endpoint part first. Use it as the email subject line for email reports to self-hosted programs. This format is not universal: on a platform submission form, the platform's own fields govern, and the title format applies only as far as the platform allows a free subject or title field.
- **State each behaviour once:** the outcome goes only in the final reproduction step ("observe that...", referencing the evidence); the description states the flaw, not the outcome. No separate "Observed result" section.
- **PoC verbatim:** copy payloads, requests, and scripts exactly as tested; a changed payload is an unvalidated one. Flag problems instead of silently fixing them.
- **PoC package ATTACHED, always:** no submission leaves without an attached PoC package, a zip of the actually-executed PoC scripts/tests plus their raw outputs (logs, request/response), on every channel (email, form, platform). The in-body reproduction section does NOT substitute for the attachment. If the package cannot be built from existing evidence artifacts, the finding is HELD and reported as a blocker, never sent narrative-only. Origin: reports closed as Not Applicable solely because no supporting file was attached.
- **Deliberately NOT adopted from Intigriti:** dual CVSS v3.1+v4.0 vectors with hand-built rationale tables (platform-form-specific; self-hosted email reports use the program's own severity matrix, checked in the three correction passes); the AI-disclosure first sentence required by the Intigriti Code of Conduct (not a rule of email channels to self-hosted programs, whose drafts carry no such line); a separate dash-style rule (already covered by a standing style discipline: prose tightened, facts unchanged).

## Pre-submission live-operations check (contract findings)

Folded from rjrajput-web3/bughunter-skills, `deep-hunt` Phase 6 step 5. Before filing ANY contract bug, verify on the LIVE chain and record in the verification record: (1) whether the team's automated bots/keepers regularly call the affected function; if yes, any stall premise is unrealistic and the finding's impact framing must say so; (2) whether any gas/parameter limit was deliberately set for Safe multisig wallets or protocol design; if yes, it is by-design and the draft must state that expectation (see "Calibrate trusted-role verdicts" above). **Deliberately NOT adopted:** the source's "submit ONLY concrete fund-drain, uncapped mint, or broken-invariant findings; NEVER submit a theoretical stall, minor, or by-design issue". That bar is stricter than a general send bar and would ban Low findings that a program explicitly welcomes. What ships is decided by the pre-report gate, the false-positive check, and a per-report human decision; this check only supplies the live-operations facts for that decision.

## Correct the draft three times

- Run three independent correction passes over the draft before it is sent, and apply the corrections from one pass before the next pass runs.

- Recompute every number in the draft from its components during each pass, and drop a token price that has no dated source.

- Check every code line, selector, and address reference against the original source during each pass.

- Check every severity and reward table against the official program page during each pass.

- Verify token decimals and units during each pass, and match narrative arithmetic to the raw log.

- Check that every cross reference points to the right control, row, and table during each pass.

- Record each pass in the verification record. A pass record is evidence, not a formality, and must contain three things: (a) the concrete list of items that pass checked, (b) the primary source quoted or cited for each check, and (c) every change actually made, written as before to after. A record that only says "checked, no errors", with no checklist and no source, counts as a pass that never happened; run the pass again and record it properly.

- Re-run the pre-report gate when a correction changes a claim, a number, or a reference in a material way.

- Do not send the draft until all three passes are recorded and no pass found a new error.

- On the light path (see "Triage"), the single focused correction pass replaces the three passes, and its record is one block with the same three contents: what was checked, the primary source, and the changes as before to after.

## Confirm delivery after sending

- After the report goes out, re-read it in your sent mailbox and confirm what actually reached the vendor: the recipient, the body, and the attachments.

- A send tool's success message is not proof of delivery. If a delivery failure or bounce notice exists, the report is not sent, whatever the tool reported; record the failure and resend through a working path.

## Companions

- Claim the verified draft in your tracking before you send, so parallel work cannot send the same finding twice.

- Know the submission channel and its gates before deep verification starts, so the verification work is aimed at what the channel will actually check.

## Verification record template

Keep one record per finding, and fill it in as the checks run. It is a working template, not extra paperwork.

```markdown
Finding:
Program:
Date:
Path taken: full / light / aborted (reason)
Duplicate check: sources searched: ; root-cause state: same root found / surface unknowable / confirmed new
Acquisition vector:
In-scope source:
Barrier: attacker-side / victim-side / none
Reachability verdict: reachable / reachable with stated capital / not reachable
Pre-severity answers (Critical and High candidates):
  1.
  2.
  3.
  4.
  5.
Correction pass 1: checked: ; primary source: ; changes: before -> after
Correction pass 2: checked: ; primary source: ; changes: before -> after
Correction pass 3: checked: ; primary source: ; changes: before -> after
PoC package: file name: ; executed by: (command or steps)
Delivery confirmation: recipient, body, and attachments re-read in sent mailbox; bounce check:
```

## Credits

Original skill by Wiru Wiranto, written from production hunting lessons. Individual rules were folded from openly shared work, always read in full and adapted rather than installed raw: the pre-severity gate from sunarus/bug-bounty-skills (triage-validation); reachability from attacker-only state and the adversarial self-check from Onefine8/bug-bounty-skills (bug-bounty-specialist); title and format discipline from intigriti/ai-report-writer; the pre-submission live-operations check from rjrajput-web3/bughunter-skills (deep-hunt).
