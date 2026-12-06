---
name: bug-bounty-pre-send-verification
description: "Verify a confirmed bug bounty finding's acquisition vector and correct its draft three times from primary sources before it is sent: trusted-role calibration, attacker-side vs victim-side acquisition barriers, a pre-severity gate, reachability from attacker-only state, draft completeness, a live-operations check, and three recorded correction passes. Use after a finding is confirmed and before its report goes out."
---

# Bug Bounty Pre-Send Verification

## Check the acquisition vector

- Run a false-positive check on the finding first (the fp-check skill in this collection) and run its premise check before anything else.

- Ask how an attacker obtains each precondition before you call a finding CONFIRMED.

- Read the program page and name the acquisition path in your own words, with the primary source that states whether that path is in scope.

- Treat the finding as failed at the gate when a precondition requires a victim to sign something for the attacker or to hand something to the attacker.

- Treat the finding the same way when the acquisition path is phishing or social engineering under the program rules, even when the mechanism itself executed cleanly.

- Record the vector in the verification record as acquisition vector, with the path, the in-scope verdict, and the primary source.

- Do not upgrade a finding on executed proof alone when the acquisition question is unanswered.

## Calibrate trusted-role verdicts

- When the only barrier to exploitation is a single trusted-role key (a keeper or operator EOA), expect a by-design verdict even when the executed proof is complete: state that expectation explicitly in the verification record before sending, and cap the claimed severity at High with the trust caveat, never Critical.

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

## Draft completeness: adversarial self-check, title and format discipline

- Every draft carries an **Adversarial Self-Check** section (folded from Onefine8, `bug-bounty-specialist`): every plausible objection with a rebuttal, such as "the owner signed it", "the audit already noted this", "duplicate of sibling X", "too contrived". An unanswered objection is a missing section. The draft is also checked complete BEFORE submit, not after: summary, affected contracts/functions, vulnerability details with the numbered attack sequence, quantified impact with honest bounds (what the attack CANNOT do), reproduction as numbered deterministic steps a stranger can follow from zero (the reproduction section IS the PoC: steps, commands, test file, observed result in one place), and a recommendation with the fix and how to verify it.
- **Title format** (folded from intigriti/ai-report-writer): `[<ASSET>] - <Type> - <Endpoint>` on one line, type abbreviated (IDOR, RXSS/SXSS/DXSS, SSRF, CSRF, SQLi, RCE, etc.), endpoint short with path parameters in `<>`, never a full URL or a descriptive sentence, never longer than 90 characters; shorten the endpoint part first. Use it as the email subject line for self-hosted reports.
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

- Record each pass in the verification record, with what it checked and what it changed.

- Re-run the pre-report gate when a correction changes a claim, a number, or a reference in a material way.

- Do not send the draft until all three passes are recorded and no pass found a new error.

## Confirm delivery after sending

- After the report goes out, re-read it in your sent mailbox and confirm what actually reached the vendor: the recipient, the body, and the attachments.

- A send tool's success message is not proof of delivery. If a delivery failure or bounce notice exists, the report is not sent, whatever the tool reported; record the failure and resend through a working path.

## Companions

- Claim the verified draft in your tracking before you send, so parallel work cannot send the same finding twice.

- Know the submission channel and its gates before deep verification starts, so the verification work is aimed at what the channel will actually check.

## Credits

Original skill by Wiru Wiranto, written from production hunting lessons. Individual rules were folded from openly shared work, always read in full and adapted rather than installed raw: the pre-severity gate from sunarus/bug-bounty-skills (triage-validation); reachability from attacker-only state and the adversarial self-check from Onefine8/bug-bounty-skills (bug-bounty-specialist); title and format discipline from intigriti/ai-report-writer; the pre-submission live-operations check from rjrajput-web3/bughunter-skills (deep-hunt).
