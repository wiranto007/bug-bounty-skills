---
name: fp-check
description: "Systematically verifies suspected security bugs to eliminate false positives, producing a TRUE POSITIVE or FALSE POSITIVE verdict with documented evidence for each. Use when asked whether a specific finding is real, exploitable, or a false positive, or to verify or validate a suspected vulnerability. Not for hunting or discovering new bugs."
---

# False Positive Check

## Purpose

Most suspected bugs are not bugs. A pattern that looks dangerous, a missing check in one function, a scary-looking arithmetic expression: each of these can collapse once the full data flow, the specification, the guard layers, or an executed reproduction is examined. This skill verifies one suspected finding at a time and ends with a verdict: TRUE POSITIVE or FALSE POSITIVE, each backed by documented evidence. It is a verification skill, not a hunting skill.

The core discipline: a claim is not real until the attacker can reach it, trigger it, and cause real security impact, proven by executed evidence. Code reading alone never confirms a finding.

## When to Use

- "Is this bug real?" or "is this a true positive?"
- "Is this a false positive?" or "verify this finding"
- "Check if this vulnerability is exploitable"
- Any request to verify or validate a specific suspected bug

## When NOT to Use

- Finding or hunting for bugs ("find bugs", "security analysis", "audit code")
- General code review for style, performance, or maintainability
- Feature development, refactoring, or non-security tasks
- When explicitly asked for a quick scan without verification

## Rationalizations to Reject

If you catch yourself thinking any of these, STOP.

| Rationalization | Why It Is Wrong | Required Action |
|---|---|---|
| "Rapid analysis of remaining bugs" | Every bug gets full verification | Return to the list, verify the next bug through all phases |
| "This pattern looks dangerous, so it is a vulnerability" | Pattern recognition is not analysis | Complete data flow tracing before any conclusion |
| "Skipping full verification for efficiency" | No partial analysis allowed | Execute all steps per the chosen verification path |
| "The code looks unsafe, reporting without tracing data flow" | Unsafe-looking code may have upstream validation | Trace the complete path from source to sink |
| "Similar code was vulnerable elsewhere" | Each context has different validation, callers, and protections | Verify this specific instance independently |
| "This is clearly critical" | Analysts are biased toward seeing bugs and overrating severity | Complete devil's advocate review; prove it with evidence |

## Step 0: Understand the Claim and Context

Before any analysis, restate the bug in your own words. If you cannot do this clearly, ask for clarification. Half of false positives collapse at this step: the claim does not make coherent sense when restated precisely.

Document:

- **What is the exact vulnerability claim?** (e.g., "heap buffer overflow in `parse_header()` when `content_length` exceeds 4096")
- **What is the alleged root cause?** (e.g., "missing bounds check before `memcpy` at line 142")
- **What is the supposed trigger?** (e.g., "attacker sends an HTTP request with an oversized Content-Length header")
- **What is the claimed impact?** (e.g., "remote code execution via controlled heap corruption")
- **What is the threat model?** What privilege level does this code run at? Is it sandboxed? What can the attacker already do before triggering this bug? (e.g., "unauthenticated remote attacker vs privileged local user"; "runs inside a browser renderer sandbox" vs "runs as root with no sandbox")
- **What is the bug class?** Classify the bug and apply the class-specific verification in the Bug-Class Verification section below, which supplements the generic phases.
- **Execution context**: When and how is this code path reached during normal execution?
- **Caller analysis**: What functions call this code and what input constraints do they impose?
- **Architectural context**: Is this part of a larger security system with multiple protection layers?
- **Historical context**: Any recent changes, known issues, or previous security reviews of this code area?

## Route: Standard vs Deep Verification

After Step 0, choose a verification path.

### Standard Verification

Use when ALL of these hold:

- Clear, specific vulnerability claim (not vague or ambiguous)
- Single component: no cross-component interaction in the bug path
- Well-understood bug class (buffer overflow, SQL injection, XSS, integer overflow, etc.)
- No concurrency or async involved in the trigger
- Straightforward data flow from source to sink

Work through the Standard Verification checklist below, sequentially, documenting findings inline.

### Deep Verification

Use when ANY of these hold:

- Ambiguous claim that could be interpreted multiple ways
- Cross-component bug path (data flows through 3+ modules or services)
- Race conditions, TOCTOU, or concurrency in the trigger mechanism
- Logic bugs without a clear spec to verify against
- Standard verification was inconclusive or escalated
- Full verification was explicitly requested

Work through the Deep Verification phases below, tracking each phase with explicit dependencies.

### Default

Start with standard. Standard verification has two built-in escalation checkpoints that route to deep when complexity exceeds the linear checklist.

## Batch Triage

When verifying multiple bugs at once:

1. Run Step 0 for all bugs first. Restating each claim often collapses obvious false positives immediately.
2. Route each bug independently (some may be standard, others deep).
3. Process all standard-routed bugs first, then deep-routed bugs.
4. After all bugs are verified, check for **exploit chains**: findings that individually failed gate review may combine to form a viable attack.

## Standard Verification

Linear single-pass checklist for straightforward bugs. Work through each step sequentially and document findings inline.

### Escalation Checkpoints

Two points in this checklist may trigger escalation to Deep Verification:

1. **After Step 1 (Data Flow)**: escalate if there are 3+ trust boundaries, callbacks or async control flow, or an ambiguous validation chain.
2. **After Step 5 (Devil's Advocate)**: escalate if any question produces genuine uncertainty you cannot resolve.

When escalating, hand off all evidence gathered so far. Deep verification continues from where the standard pass left off.

### Step 1: Data Flow

Trace data from source to the alleged vulnerability sink.

- Map trust boundaries crossed (internal/trusted vs external/untrusted).
- Identify all validation and sanitization between source and sink.
- Check API contracts: many APIs have built-in bounds protection that prevents the alleged issue.
- Check for environmental protections (compiler, runtime, OS, framework) that prevent exploitation entirely, not just raise the bar.
- Apply the class-specific checks from Bug-Class Verification below.

**Key pitfall**: analyzing the vulnerable code in isolation. Conditional logic upstream may make the vulnerability mathematically unreachable. Trace the full validation chain.

### Step 2: Exploitability

Prove the attacker can trigger the vulnerability.

- **Attacker control**: prove the attacker controls data reaching the vulnerable operation. Internal storage set by trusted components is not attacker-controlled.
- **Bounds proof**: for integer/bounds issues, create an explicit algebraic proof using the template in Evidence Templates below. Verify: IF validation_check_passes THEN bounds_guarantee_holds.
- **Race feasibility**: for race conditions, prove concurrent access is actually possible. Single-threaded initialization and synchronized contexts cannot have races.

### Step 3: Impact

Determine whether exploitation has real security consequences.

- Distinguish real security impact (RCE, privilege escalation, info disclosure) from operational robustness issues (crash recovery, cleanup failure).
- Distinguish primary security controls from defense-in-depth. Failure of a defense-in-depth measure is not a vulnerability if primary protections remain intact.

### Step 4: PoC Sketch

Create a pseudocode PoC showing the attack path. Executable and unit test PoCs are optional for standard verification.

```
Data Flow: [Source] -> [Validation?] -> [Transform?] -> [Vulnerable Op] -> [Impact]
Attacker controls: [what input, how]
Trigger: [pseudocode showing the exploit path]
```

See Evidence Templates below for the full PoC template.

### Step 5: Devil's Advocate Spot-Check

Answer these 7 questions. If any produces genuine uncertainty, escalate to deep verification.

**Against the vulnerability:**

1. Am I seeing a vulnerability because the pattern "looks dangerous" rather than because it actually is? (pattern-matching bias)
2. Am I incorrectly assuming attacker control over trusted data? (trust boundary confusion)
3. Have I rigorously proven the mathematical condition for vulnerability can occur? (proof rigor)
4. Am I confusing defense-in-depth failure with a primary security vulnerability? (defense-in-depth confusion)
5. Am I hallucinating this vulnerability? Analysts are biased toward seeing bugs everywhere. Is this actually real or am I pattern-matching on scary-looking code? (self-check)

**For the vulnerability (always ask: false-negative protection):**

6. Am I dismissing a real vulnerability because the exploit seems complex or unlikely?
7. Am I inventing mitigations or validation logic that I have not verified in the actual source code? Re-read the code after reaching a conclusion.

### Step 6: Gate Review

Apply all six gates from Gate Reviews below and all 14 items from the False Positive Patterns checklist below to reach a verdict.

## Deep Verification

Full task-based verification for complex bugs. Use when routing selects the deep path, or when standard verification escalates.

### If Escalated from Standard

1. Review all evidence gathered during the standard pass. Do not repeat completed work.
2. Identify which phases below are already satisfied by existing evidence.
3. Work the remaining phases, starting from where standard left off.
4. Preserve and reference all prior findings.

### Phases

**Phase 1: Data Flow Analysis**

- 1.1 Map trust boundaries (internal/trusted vs external/untrusted) and trace data from source to alleged vulnerability. Apply class-specific verification. **Key pitfall**: analyzing code in isolation without tracing the full validation chain. Conditional logic upstream may make the vulnerable code mathematically unreachable.
- 1.2 Check API contracts before claiming overflows: many APIs have built-in bounds protection that prevents the alleged issue regardless of inputs.
- 1.3 Before concluding vulnerability, verify that no compiler, runtime, OS, or framework protections prevent exploitation. Note: mitigations like ASLR and stack canaries raise the exploitation bar but do not eliminate the vulnerability itself. Distinguish "prevents exploitation entirely" (e.g., a safe type system) from "makes exploitation harder" (e.g., ASLR).
- 1.4 Check if similar code patterns exist elsewhere and are handled safely. Review test coverage, code review history, and design documentation for this area.

**Phase 2: Exploitability Verification (blocked by Phase 1)**

- 2.1 Prove the attacker controls the data reaching the vulnerability. **Key pitfall**: assuming network or external data reaches the operation without tracing the actual path. Internal storage set by trusted components is not attacker-controlled.
- 2.2 Create explicit algebraic proofs for bounds-related issues. Use the template in Evidence Templates. Verify: IF validation_check_passes THEN bounds_guarantee_holds.
- 2.3 For race conditions, prove concurrent access is actually possible. **Key pitfall**: assuming race conditions in single-threaded initialization or synchronized contexts.
- 2.4 Assess the full attack surface: input control, validation bypass paths, timing dependencies, and state manipulation.

**Phase 3: Impact Assessment (blocked by Phase 2)**

- 3.1 Distinguish real security impact (RCE, privilege escalation, info disclosure) from operational robustness issues.
- 3.2 Distinguish primary security controls from defense-in-depth. Failure of a defense-in-depth measure is not a vulnerability if primary protections remain intact.

**Phase 4: PoC Creation (blocked by Phase 3)**

Always create a pseudocode PoC. Additionally, create executable and/or unit test PoCs when feasible:

1. **Pseudocode with data flow diagrams** showing the attack path (always)
2. **Executable PoC** in the target language demonstrating the vulnerability (if feasible)
3. **Unit test PoC** exercising the vulnerable code path with crafted inputs (if feasible)
4. **Negative PoC**: demonstrate the gap between normal operation and the exploit path: what preconditions must hold for the vulnerability to trigger, and why they do not hold under normal conditions.
5. Verify the PoC demonstrates the vulnerability.

See Evidence Templates below for PoC templates.

**Phase 5: Devil's Advocate Review (blocked by Phase 4)**

Before the final verdict, systematically challenge the vulnerability claim. Assume you are biased toward finding bugs and rating them as critical. Actively work against that bias.

**Challenges arguing AGAINST the vulnerability:**

1. What non-vulnerability explanations exist for this code pattern?
2. How would the original developers justify this implementation?
3. What crucial system architecture context might be missing?
4. Am I seeing a vulnerability because the pattern "looks dangerous" rather than because it actually is?
5. Even if validation looks insufficient, does it actually prevent the claimed condition?
6. Am I incorrectly assuming attacker control over trusted data?
7. Have I rigorously proven the mathematical condition for vulnerability can occur?
8. Beyond theoretical possibility, is this practically exploitable?
9. Am I confusing defense-in-depth failure with a primary security vulnerability?
10. What compiler, runtime, or OS protections might prevent exploitation?
11. Am I hallucinating this vulnerability? Analysts are biased toward seeing bugs everywhere and rating every finding as critical. Is this actually a real, exploitable issue or am I pattern-matching on scary-looking code?

**Challenges arguing FOR the vulnerability (false-negative protection):**

12. Am I dismissing a real vulnerability because the exploit seems complex or unlikely?
13. Am I inventing mitigations or validation logic that I have not verified in the actual source code? Re-read the code after reaching a conclusion.

See Evidence Templates below for the devil's advocate documentation template.

**Gate Review (blocked by Phase 5)**

Apply the six gates from Gate Reviews below to reach a verdict.

## Gate Reviews and Verdicts

Before reporting ANY bug as a vulnerability, all six gate reviews must pass. Evaluate these during the gate review, after all phases are complete.

| Gate | Criterion | Pass | Fail |
|------|-----------|------|------|
| **1. Process** | All phases completed with documented evidence | Evidence exists for every phase | Phases lack concrete evidence |
| **2. Reachability** | Attacker can reach and control data at the vulnerability | Clear evidence of attacker-controlled path, PoC confirms | Cannot demonstrate attacker control or reachability |
| **3. Real Impact** | Exploitation leads to RCE, privilege escalation, or info disclosure | Direct impact with concrete scenarios | Only an operational robustness issue |
| **4. PoC Validation** | PoC (pseudocode, executable, or unit test) demonstrates the attack path | Shows attacker control, trigger, and impact | PoC fails to show attack path or impact |
| **5. Math Bounds** | Mathematical analysis confirms the vulnerable condition is possible | Algebraic proof shows the condition is possible | Math proves validation prevents it |
| **6. Environment** | No environmental protections entirely prevent exploitation | Protections do not eliminate the vulnerability | Environmental protections block it entirely |

### Verdict Format

- **TRUE POSITIVE**: all gate reviews pass: `BUG #N TRUE POSITIVE - [brief vulnerability description]`
- **FALSE POSITIVE**: any gate review fails: `BUG #N FALSE POSITIVE - [brief reason for rejection]`

If any phase fails verification, document the failure with evidence and continue all remaining phases. Issue the FALSE POSITIVE verdict only after all phases are complete.

### Example Verdict

```
BUG #3 FALSE POSITIVE - Integer underflow in packet_handler.c:142
  Gate 5 (Math Bounds) FAIL: validation at line 98 ensures packet_size >= 16,
  making (packet_size - header_size) >= 8. Underflow is mathematically impossible.
```

## Bug-Class Verification

Different bug classes require different verification approaches. After classifying the bug in Step 0, apply the class-specific requirements below **in addition to** the generic verification phases.

### Memory Corruption

Buffer overflow, heap overflow, stack overflow, out-of-bounds read/write, use-after-free, double-free, type confusion.

**Language safety check first:** memory corruption in safe Rust, Go (without `unsafe.Pointer`/cgo), or managed languages (Java, C#, Python) is almost always a false positive: the type system or runtime prevents it. Verify whether the code is in an `unsafe` block (Rust), uses cgo/`unsafe.Pointer` (Go), or calls native code via JNI or P/Invoke. If the code is entirely in the safe subset, reject the memory corruption claim unless it involves a compiler bug or soundness hole.

**Verify:**

- What exactly gets corrupted? (which object, field, or memory region)
- What is the corruption size and offset? Can the attacker control them?
- Is the corruption a useful exploitation primitive (arbitrary read/write, vtable overwrite, function pointer overwrite) or just a crash?
- What allocator is in use (glibc, tcmalloc, jemalloc, Windows heap)? Does it have hardening that blocks exploitation?
- For use-after-free: trace the object lifetime. What frees it, what reuses the memory, can the attacker control the replacement object?
- For type confusion: prove the type mismatch exists and that misinterpretation of the data leads to a useful primitive.

### Logic Bugs

Authentication bypass, access control errors, incorrect state transitions, confused deputy, privilege escalation through API misuse.

**Verify:**

- Check against the specification, RFC, or design docs, not just the code. Does the implementation match the intended behavior?
- Map all state transitions. Can the system reach a state the developer did not anticipate?
- Identify implicit assumptions that are never enforced in code.
- For auth bugs: verify ALL authentication and authorization paths, not just the one that appears broken. Is there a secondary check that catches it?
- Logic bugs pass every bounds check and mathematical proof. Do not let clean static analysis convince you it is a false positive.

### Race Conditions

TOCTOU, data races, signal handling races, concurrent state modification.

**Verify:**

- What is the actual race window? Is it nanoseconds or seconds?
- Can the attacker widen the window (e.g., by stalling a thread with a slow network mount, large allocation, or CPU contention)?
- Verify the threading model: what threads or processes can actually access this data concurrently?
- Check all synchronization primitives in use: mutexes, atomics, RCU, lock-free structures.
- For TOCTOU on the filesystem: can the attacker control the path between check and use (symlink races)?

### Integer Issues

Overflow, underflow, truncation, signedness errors, wraparound.

**Verify:**

- What are the exact integer types and their ranges at every point in the computation?
- Is the overflow signed (undefined behavior in C/C++, the compiler may exploit this) or unsigned (defined wraparound)?
- Trace the integer through all casts, conversions, and promotions. Where does truncation or sign extension occur?
- After the integer issue occurs, is the resulting value actually used in a dangerous way (allocation size, array index, loop bound)?
- Check if compiler warnings (`-Wconversion`, `-Wsign-compare`) flag this.

### Crypto Weaknesses

Weak algorithms, bad parameters, nonce reuse, padding oracle, insufficient randomness, timing channels.

**Verify:**

- Check parameter choices against current standards (NIST, IETF) and known attacks. "AES-128" is fine; "DES" is not.
- Verify randomness sources. Is the PRNG cryptographically secure? Is it properly seeded?
- For nonce reuse: prove the same nonce can actually be used twice in practice, not just theoretically.
- For timing side channels: is the code actually reachable by an attacker who can measure timing? Network jitter may make remote timing attacks impractical.
- Compare the implementation against a reference implementation or test vectors from the spec.

### Injection

SQL injection, XSS, command injection, server-side template injection, path traversal, LDAP injection.

**Verify:**

- Trace attacker input from entry point to the sink (query, command, template, filesystem path). Is there any sanitization or escaping along the way?
- Check if the framework provides automatic escaping (e.g., parameterized queries, template auto-escaping). If so, is it actually enabled and not bypassed?
- For XSS: what context does the input land in (HTML body, attribute, JavaScript, URL)? Each requires different escaping.
- For path traversal: is the path canonicalized before the access check? Can `../` or null bytes bypass validation?
- Test actual payload delivery through all intermediate processing: encoding, decoding, and transformation steps may neutralize or enable the payload.

### Information Disclosure

Uninitialized memory reads, error message leaks, timing side channels, padding oracles.

**Verify:**

- What specific data leaks? Not all leaks are equal: a stack leak revealing an ASLR base or canary is critical; one revealing a static string is worthless.
- Is the leaked data actually useful to an attacker for further exploitation (ASLR bypass, session tokens, crypto keys)?
- For uninitialized memory: prove the memory is actually uninitialized at the point of read, not just potentially uninitialized on some code path.
- For timing side channels: can the attacker make enough measurements with sufficient precision? What is the noise level?
- For error messages: does the error path actually reach the attacker, or is it logged server-side only?

### Denial of Service

Algorithmic complexity, resource exhaustion, crash bugs, infinite loops, memory bombs.

**Verify:**

- What is the resource consumption ratio? Attacker sends X bytes, server consumes Y resources. Is the amplification meaningful?
- Can the resource be reclaimed (connection closes, memory freed) or is it permanent exhaustion?
- For algorithmic complexity: what is the actual worst-case input? Prove it triggers worst-case behavior, do not just claim O(n^2).
- For crash bugs: is the crash reliably triggerable, or does it depend on specific heap or stack layout?
- Does the service restart automatically? A crash that causes a 100ms restart is different from one that requires manual intervention.

### Deserialization

Unsafe deserialization, object injection, gadget chain exploitation.

**Verify:**

- Does the attacker actually control the serialized data that reaches the deserialization call?
- Does a usable gadget chain exist in the classpath or import graph? Without a gadget chain, unsafe deserialization is a design smell, not an exploitable bug.
- What deserialization library and version is in use? Are there known gadget chains for it?
- Are there type restrictions, allowlists, or look-ahead deserialization filters that block dangerous classes?
- For language-specific cases: Java `ObjectInputStream`, Python `pickle`, PHP `unserialize`, .NET `BinaryFormatter` each have different exploitation characteristics.

## False Positive Patterns

Apply ALL items in this checklist to EACH potential bug during verification.

### Checklist

1. **Trace the full validation chain.** Do not analyze isolated code snippets. Trace backwards to find ALL validation that precedes potentially dangerous operations. Network packet size operations may look dangerous but often have bounds validation earlier in the function.
2. **Map the complete conditional logic flow.** Vulnerable-looking code may be unreachable due to conditional logic that creates mathematical guarantees. Example: array access `buffer[length-4]` appears unsafe when `length < 4`, but if the code is only reachable when `length > 12` due to earlier validation, the vulnerability is impossible. Verify: what conditions must be met to reach the alleged vulnerability? Do those conditions mathematically prevent the vulnerability scenario? Are there minimum size or length requirements that guarantee safe access?
3. **Identify defensive programming patterns.** Distinguish actual vulnerabilities from defensive assertions and validations. `ASSERT(size == expected_size)` followed by size-controlled operations is defensive, not vulnerable. Verify that checks actually prevent the alleged vulnerability.
4. **Confirm exploitable data paths.** Only report vulnerabilities with CONFIRMED exploitable data flow paths. Do not assume network-controlled data reaches dangerous functions without tracing the actual path step by step.
5. **Understand data source context.** Distinguish data sources and their trust levels. API return values, compile-time constants, and network data have different risk profiles. Determine the actual source and whether it is attacker-controlled.
6. **Analyze bounds validation logic.** Look for mathematical relationships between validation checks and subsequent operations. If `packet_size >= MIN_SIZE` is checked and `MIN_SIZE >= sizeof(header)`, then `packet_size - sizeof(header)` cannot underflow.
7. **Verify TOCTOU claims.** Time-of-check-time-of-use issues require proof that the checked value can change between check and use. If a size is checked and immediately used in the same function with no external modification possible, there is no TOCTOU.
8. **Understand API contracts and trust boundaries.** Always understand API contracts before claiming buffer overflows. Some APIs have built-in bounds protection and cannot write beyond the buffer regardless of input parameters.
9. **Distinguish internal storage from external input.** Internal storage systems (configuration stores, registries) are controlled by trusted components, not attackers. Values set during installation by trusted components are not attacker-controlled.
10. **Do not confuse pattern recognition with vulnerability analysis.** Code patterns that "look vulnerable" may be safely implemented due to context and API contracts. Size parameters being modified does not mean buffer overflow if the API prevents writing beyond bounds.
11. **Verify concurrent access is actually possible.** Do not assume race conditions exist without proving concurrent access patterns. Single-threaded initialization contexts cannot have race conditions. Verify the threading model and synchronization mechanisms.
12. **Assess real vs theoretical security impact.** Focus on vulnerabilities with actual security impact. Storage failure for non-critical data is an operational issue, not a security vulnerability. Ask: would this lead to code execution, privilege escalation, or information disclosure?
13. **Understand defense-in-depth vs primary controls.** Failure of a defense-in-depth mechanism is not always a vulnerability if primary protections exist. Token cleanup failure is not critical if tokens are single-use by design at the server.
14. **Apply the checklist rigorously, not superficially.** Having a checklist does not prevent false positives if it is not applied systematically. For EVERY potential vulnerability, work through ALL checklist items before concluding.

### Red Flags for False Positives

**Pattern-based:** reporting vulnerabilities in validation or bounds-checking code itself; claiming TOCTOU without proving the value can change; ignoring preceding validation logic; assuming network data reaches operations without tracing the path; confusing defensive programming (assertions, checks) with vulnerabilities; analyzing vulnerable-looking patterns without tracing the conditional logic that controls reachability; reporting "vulnerabilities" in error handling or cleanup code; flagging size calculations without understanding mathematical constraints; identifying "dangerous" functions without checking if inputs are bounded; claiming buffer overflows in fixed-size operations with compile-time bounds; reporting race conditions in single-threaded or synchronized contexts.

**Context-blind:** analyzing code snippets without understanding broader system design; ignoring architectural guarantees (single-writer, trusted input sources); missing that "vulnerable" code is unreachable due to earlier validation; confusing debug or development code paths with production paths; reporting issues in code that only runs during trusted installation or setup; flagging theoretical issues that cannot occur due to system architecture; missing that alleged vulnerabilities are prevented by framework or language guarantees; reporting issues in test-only or debug-only code paths as production vulnerabilities.

**Mathematical and bounds:** reporting integer underflow without proving the mathematical condition can occur; claiming buffer overflow when bounds are mathematically guaranteed by validation; missing that conditional logic creates mathematical impossibility of vulnerable conditions; reporting off-by-one errors without checking if loop bounds prevent the condition; claiming memory corruption when allocation sizes are verified sufficient; reporting arithmetic overflow without checking if input ranges prevent the condition.

**API contract misunderstanding:** claiming buffer overflows when APIs have built-in bounds checking; reporting memory corruption for APIs that manage their own memory safely; missing that return values are already validated by the API contract; confusing API parameter modification with vulnerability when the API prevents unsafe modification; reporting issues explicitly handled by the API's safety guarantees; missing that seemingly dangerous operations are safe due to API implementation details.

## Evidence Templates

Use these templates when documenting verification evidence for each bug.

### Data Flow Documentation

```
Bug #N Data Flow Analysis
Source: [exact location] - Trust Level: [trusted/untrusted]
Path: Source -> Validation1[file:line] -> Transform[file:line] -> Vulnerability[file:line]
Validation Points:
  - Check1: [condition] at [file:line] - [passes/fails/bypassed]
  - Check2: [condition] at [file:line] - [passes/fails/bypassed]
```

### Mathematical Bounds Proof

```
Bug #N Mathematical Analysis
Claim: Operation X is vulnerable to [overflow/underflow/bounds violation]
Given Constraints: [list all validation conditions]

Algebraic Proof:
1. [first constraint from validation]
2. [constant or known value]
3. [derived inequality]
...
N. Therefore: [vulnerability confirmed/debunked] (Q.E.D.)

Conclusion: [vulnerability is/is not mathematically possible]
```

**Example:**

```
Given: validation ensures (input_size >= MIN_SIZE)
Given: MIN_SIZE = 16, header_size = 8
Prove: (input_size - header_size) cannot underflow

1. input_size >= MIN_SIZE             (from validation)
2. MIN_SIZE = 16                      (constant)
3. header_size = 8                    (constant)
4. input_size >= 16                   (substitution of 1,2)
5. input_size - 8 >= 16 - 8          (subtract header_size from both sides)
6. input_size - header_size >= 8     (simplification)
7. Therefore: underflow impossible    (Q.E.D.)
```

### Attacker Control Analysis

```
Bug #N Attacker Control Analysis
Input Vector: [how attacker provides input]
Control Level: [full/partial/none]
Constraints: [what limits exist on attacker input]
Reachability: [can attacker-controlled data reach vulnerable operation?]
```

### PoC: Pseudocode with Data Flow Diagram

```
PoC for Bug #N: [Brief Description]

Data Flow Diagram:

[External Input] -> [Validation Point] -> [Processing] -> [Vulnerable Operation]
     |                    |                   |                    |
  Attacker           (May be bypassed)    (Transforms data)   (Unsafe operation)
  Controlled              |                   |                    |
     |                    v                   v                    v
  [Malicious Data] -> [Insufficient Check] -> [Processed Data] -> [Impact]

PSEUDOCODE:
function vulnerable_operation(user_data):
    validation_result = weak_validation(user_data)  // Explain why this fails
    processed_data = transform_data(user_data)      // Show transformation
    unsafe_operation(processed_data)               // Show vulnerability trigger
```

### Devil's Advocate Review

```
Bug #N Devil's Advocate Review
Vulnerability Claim: [brief description]

For each of the 13 questions from the devil's advocate review, document your answer:
1-11. [Challenges arguing AGAINST the vulnerability]
12-13. [Challenges arguing FOR the vulnerability - false-negative protection]

Final Assessment: [Vulnerability confirmed/debunked with reasoning]
```

## Additional Hardened Rules

The rules below were added from production hunting experience. Each one exists because a finding that passed the generic phases above still collapsed at triage. Apply them on top of the generic phases, not instead of them.

### Evidence Floor and Feature Preconditions

Two standing rules for every verdict, both routes:

1. **Hard-evidence floor.** A reasoning pass may never confirm a finding on its own, and may never lower a classification below the floor set by deterministic evidence: a template or scanner matcher that actually fired, a service that answered the probe, a route that served a credential, a failed deterministic check. All of these set the floor at CONFIRMED-class evidence. A version string inside an affected range, without more, floors at NEEDS_VALIDATION, never CONFIRMED.
2. **Feature precondition before any CVE verdict.** A version match is not a verdict. Before calling a CVE applicable, probe the service feature the exploit requires (is the old protocol actually enabled? is the vulnerable feature flag on? is the unauthenticated channel actually reachable?). Feature absent means the CVE is NOT_APPLICABLE for that host regardless of version. Record which precondition was probed and its result in the verification record.

### Premise-vs-Spec Check and the Executed-Evidence Bar

Two extra checks are mandatory before any finding is called CONFIRMED:

1. **Premise-vs-spec check.** Verify the claim's premise against the target's OWN specification and official documentation (spec text, developer docs, protocol design docs), not just against the code. If the documented design describes the exact behavior claimed as a bug, the finding is FALSE POSITIVE (intended design), no matter how odd the code looks in isolation. Example failure: a report claiming balances were stored in the wrong unit, when the docs stated all balances are stored in micro-units by design.
2. **Executed-evidence bar.** A finding verified only by reading code, with no executed PoC and no reproduced behavior, must NOT be upgraded to CONFIRMED for sending unless an explicit decision is made for that report. Code-only observations stay INCONCLUSIVE or held.

Record both checks explicitly in the verification record ("premise-vs-spec: PASS/FAIL plus source", "executed evidence: yes/no").

### Two-Sided PoC

Every PoC must have TWO sides, run in the same session:

1. **Attack side**: must fail exactly the way the bug predicts (on-chain, in a fork, or in the running system).
2. **Control side**: the same flow with normal input must succeed.

Verdicts from the pair, not from one side:

- **CONFIRMED**: attack side fails as predicted AND control side succeeds, both verified.
- **FALSE POSITIVE**: attack side succeeds when the bug predicts failure, OR the control side fails the same way as the attack side.
- **INCONCLUSIVE**: the PoC never ran clean to the end (environment or setup failure). Fix the environment and re-run; never change the verdict on a broken run.

**A test that "passes" while no transaction was ever sent is not evidence.** Distinguish a real failure of the target from a client-side error (type error, program not found, bad address) with an assertion that separates the two. A client-side error making a test look green proves nothing. One candidate per PoC; never mix several candidates in one test.

### Statistical-Sample Rule for Timing and Race Signals

For **timing, race, and side-channel signals** (timing oracles, race windows, cache timing, response-time differentials), one fast or slow response is never a finding:

1. **n >= 10 interleaved trials**: attack and control trials alternating, not batched (batching confounds drift with signal).
2. **Signal = >= 2 sigma above the control mean.** Anything below that is noise.
3. **Two outliers = jitter, not signal.** A pair of deviating samples with no stable separation is not a finding.

Record in the verification record: "n=<trials>, control mean plus/minus sigma, attack mean, separation=<x> sigma". This applies only where the signal IS timing or count, never as a substitute for the two-sided PoC where a deterministic effect exists.

### Revert-Path and Custom-Error Check

A claim built from trace or storage analysis ("this slot is written, never cleared, never checked") is NOT evidence about what the function *does* when called. Before CONFIRMED, execute the actual path end to end and inspect the revert side: does the call revert, with what custom error selector, on which variants (direct call, via operator or approved caller, via alternate entry points)? A guard that lives on the revert path is invisible to a write sweep.

Example failure: a token mapping was set at mint and never cleared, so a bypass was claimed CONFIRMED at trace level. Every transfer path reverted with a custom `Soulbound()` error, so the token could never move and the bypass could not exist. Fork execution falsified it the same day.

Record in the verification record: "revert/custom-error check: PASS/FAIL plus selectors observed per variant".

### Numbers from Execution, Not Arithmetic

Every impact number in a claim must come from executed output: a fork or local run's logs, or a read call against the pinned state. Never from the analyst's own off-chain arithmetic over raw state (hex times scale, manual unit conversion, assumed formulas). Off-chain arithmetic may *predict* a number; only execution *establishes* it. Narrative counts (participants, rows, totals) are matched against the raw logs the same way. Hex-to-decimal conversions must be done by tooling, never mentally: a misread slot value cost a full verification cycle in one real case.

Record in the verification record: "impact numbers: all from executed output at pinned state: yes/no".

### Sequence Execution, Gate-Order Masking, Revert-Path Sweep

1. **Execute the sequence, do not just read the guards (blocking and griefing claims).** A claim of the form "X blocks Y" must be proven by executing the FULL sequence: the attack step as the attacker, then the victim step as the owner, PLUS a control (victim step without the attack step). A finalize function that never clears the record the gated function checks on is not a block if the victim step still succeeds afterward.
2. **Gate-order masking.** State and time checks placed BEFORE the auth check can hide that a function has NO auth check at all. When mapping guards, verify the auth check EXISTS in this function's own body or its helper chain. Never infer it from sibling functions: in one real case, two lifecycle functions had no owner check (only state and time gates) while two sibling functions in the same contract were owner-only. Live probes from a random account plus disassembly order proved the absence.
3. **Revert-path sweep for "never cleared/checked" claims.** A claim that a mapping or flag "is never cleared or checked" must sweep REVERT paths and custom-error selectors in the relevant function, not only storage writes.

### Acquisition-Vector Check

Executed proof does not rescue an out-of-scope acquisition vector. Rule: when the acquisition-vector check shows the sole path to a precondition is a victim signing or handing something to the attacker (for example, the only way to obtain the victim signature a replay needs is phishing, which the program classifies as out of scope), the verdict for sending purposes is FAILED AT THE GATE, regardless of how clean the executed proof is. Record the vector verdict in the verification record; never let a green PoC argue past it.

Example: a session-replay mechanism was CONFIRMED end to end with 11 of 11 executed checks, and the report was still rejected: by design, already decided, and the only way to obtain the victim signature the replay needs is phishing.

### Popular-Class Dupe Re-Check

For mechanisms on small, crowded surfaces (wallet-connect and approval flows are the standing example), the hypothesis-stage duplicate check is not enough: many hunters work the same small surface, and the duplicate often lands while the PoC is being built. Re-run the duplicate check immediately BEFORE any expensive visual or PoC investment on such a surface, not only at hypothesis time.

### Fix-Inversion Proof

For a candidate with an executed reproduction, ALSO prove the fix flips it: patch the root cause (the identified line, not a surrounding mitigation) and re-run the same reproduction. It must now fail safely. Record as `fix_inversion: executed (fail to safe)` or `reasoned (argued against the invariant, not run)`. An executed fix-inversion materially strengthens a CONFIRMED verdict. A candidate whose "fix" is generic advice ("add validation", "use a lock") with no identified line has no fix-inversion item. This is a strengthening check inside fp-check, not a new pre-report gate.

### Web2 and API Auto-Reject Checklist

Before promoting a web or API candidate, check these four killers. Any one that holds (with the stated exception absent) makes the candidate FALSE POSITIVE at any score. Read the guard layers FIRST (global middleware, router, controller, schema validation, ORM extension or row-level security, DB constraints) before ever claiming "no auth".

1. **Upstream schema rejection**: the input is already rejected before business logic by a schema validator (Zod, Joi, Pydantic, class-validator) or GraphQL scalar typing.
2. **Implicit tenant scoping**: the DB connection enforces row-level security, or a global ORM client extension auto-adds `tenant_id` from the session. EXCEPTION: do NOT auto-reject when the vulnerable path uses a service role, a `BYPASSRLS` role, a raw SQL connection, or an explicit extension opt-out. Note the bypass and keep scoring.
3. **Compensating DB constraint**: the schema enforces a `UNIQUE INDEX`, `FOREIGN KEY`, or `CHECK (balance >= 0)` that rolls the transaction back on violation. The constraint must cover the EXACT invariant violated: a `UNIQUE` index does not stop concurrent partial refunds that each pass individually; an aggregate `CHECK` or a row lock does.
4. **Benign idempotent side effect**: concurrency or replay only touches a non-sensitive `updated_at` timestamp or a read-only cache warm-up.

### Kill-Fast Rules and Retraction Discipline

**Kill-fast (triage speed, not a verdict shortcut):** kill a lead fast when (1) the Step 0 template cannot be filled in 5 minutes; (2) it needs more than 2 preconditions simultaneously; (3) "what does the attacker walk away with?" has no tangible answer; (4) it is "admin can do X" (never a bug); (5) it is documented behaviour (premise-vs-spec, see above); (6) 30+ minutes on one question with no reproducible PoC. Killed leads are recorded with the reason in the verification record, never silently deleted.

**Retraction discipline:** when a previously claimed finding fails reproduction, NEVER silently drop it. Append a retraction entry to the finding's record (and to the report appendix if already sent): original signal (one line), disproving evidence (concrete reproduction step plus observation), why it looked like a bug (root cause of the false positive: e.g., non-unique marker, status-code-only confidence, server policy mistaken for a state oracle, single-sample timing claim), retraction date. A self-retraction reads "the researcher validates their own work"; a triager-retraction reads "noise". If a finding stops reproducing within 24h of submission, retract pre-emptively the same way.

### Mitigation Hunt: Flow Trace and Marginal-Impact Question

The most common reason a technically-correct finding gets rejected: another layer already stops the attack. Before calling a candidate CONFIRMED, trace the FULL flow:

1. **Where does the input come from?** Who can produce it, under what conditions?
2. **Everywhere it is used.** Follow the value through every function, contract, service, and storage layer it touches.
3. **What stops it on the way?** Look specifically for: hash or context binding (AEAD associated data, domain separators); signature verification over the exact bytes that matter; access control on the CONSUMER side, not just the producer side; sanity bounds, rate limits, allowlists in a different module; front-end or off-chain guards that are actually enforced server-side.
4. **End-to-end proof.** No CONFIRMED until an end-to-end exploit or concrete impact is demonstrated. "Missing check" plus "mitigated elsewhere" equals no finding.

**Marginal-impact question** (ask before drafting): "If this bug did not exist, does the attacker already have a bigger attack?" If yes, the finding adds nothing. Do not report it. Record the answer in the verification record.

### Clean-Room Replica (Untrusted-Repo PoC Hygiene)

Applies ONLY when the target's repo itself is untrusted (unknown origin, build scripts you have not audited): clone for static reading only. Never run test, install, or build scripts inside the cloned repo. Replicate the vulnerable logic in your own workspace files from your static reading (copy the exact arithmetic of the affected functions; mock everything external), write the exploit as a test against the replica with explicit assertions per claimed impact, run it 3 times, and cross-check the replica's numbers against live state with read-only calls at the pinned block. The both-branch check (same PoC against vulnerable logic: exploit passes; and fixed logic: exploit fails) is the fix-inversion idea applied to branches.

**Boundary (hard):** a replica-only PoC NEVER upgrades a finding to CONFIRMED for sending. The CONFIRMED standard stays the fork PoC against live state at a pinned block, plus fp-check and the pre-report gate. The clean-room replica is hygiene for untrusted code, not a weaker evidence bar.

## Final Summary

After processing ALL suspected bugs, provide:

1. **Counts**: X TRUE POSITIVES, Y FALSE POSITIVES
2. **TRUE POSITIVE list**: each with a brief vulnerability description
3. **FALSE POSITIVE list**: each with a brief reason for rejection

## Credits

Base skill: the Trail of Bits false-positive-check skill (agents for data-flow analysis, exploitability verification, and PoC building; the Trail of Bits mark shipped in the original skill's assets). Hardened in production hunting with rules folded from openly shared work, always adapted rather than installed raw: evidence floor and feature preconditions (CVEngine); two-sided PoC (Kabantuhi/bug-bounty-audit-skill); statistical-sample rule (NULL200OK); fix-inversion proof and Web2 auto-reject checklist (BoyzaVZ/bounty-hunter-toolkit); kill-fast rules and retraction discipline (sunarus/bug-bounty-skills); mitigation hunt and clean-room replica (rjrajput-web3/bughunter-skills).
