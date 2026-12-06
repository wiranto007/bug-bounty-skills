---
name: evidence-hygiene
description: "Evidence capture and redaction discipline for bug bounty submissions: cookie and PII redaction, HAR sanitization, Burp and DevTools screenshot hygiene, capture order, and post-submission rotation. Use before capturing any PoC screenshot or attaching any evidence file."
---

# Evidence Hygiene: PoC Capture & Redaction

Adapted from Claude-BugHunter by Sachin Sharma (elementalsouls/Claude-BugHunter), MIT license. Rewritten into this skill format.

Use this skill BEFORE taking a screenshot, exporting a HAR, or attaching any evidence to a submission. The core principle: bug bounty evidence exists to convince a triager. Anything beyond that, a live cookie, real user PII, or data that does not help reproduction, must not ship with it.

## 1. Categories of sensitive data

Every PoC artifact (screenshot, HAR, raw HTTP request, terminal transcript) can carry data that needs different handling:

| Category | Examples | Handling |
|---|---|---|
| Your own account secrets | Session cookie, OAuth token, refresh token, API key | Always redact, including on private platform attachments |
| Other users' PII | Real name, email, phone number, address, profile photo, account ID | Redact, unless you are demonstrating cross-account impact; even then minimize it and cover faces |
| Metadata that helps the triager | Trace ID (`x-datadog-trace-id`), request ID, server timestamp, your test account UID/email, GraphQL operation name, response shape | Leave visible; it helps the triager correlate logs and reproduce |
| Throwaway test account password | Password of a disposable test account | May appear in a screenshot only if rotated immediately after submission so the value is dead. A password in real use must never appear |

## 2. Cookie redaction protocol

### What must be covered

- Session cookie values; the name differs per target (`authn`, `session`, `sid`, `__Secure-id`, and similar)
- `csrf-token` when it is bound to your session
- The `Authorization` header (Bearer token, JWT)
- The `Cookie` request header value for session-bearing cookies
- The `Set-Cookie` response header value for session-bearing cookies

### What is safe to leave visible

- Cloudflare cookies (`__cf_bm`, `_cfuvid`); they are bot management, not sessions
- Analytics cookies (`ajs_anonymous_id`, `_ga`)
- Trace correlation IDs (`x-datadog-trace-id`, `x-request-id`)
- Server/framework headers (`Server: cloudflare`, `X-Frame-Options`)
- Your own test account email/UID

### Redaction methods, most practical first

**Method A, never capture the cookie in the first place (preferred).** For DevTools Console PoCs, use `credentials: 'include'` so the browser sends cookies automatically and the cookie never appears in the output; screenshot the Console output, not the Headers panel of the Network tab. For Burp Repeater PoCs, drag the request/response panel divider down to hide the request body before screenshotting; for Intruder, capture only the Results table.

**Method B, black bar in an image editor.** If a capture unavoidably contains a cookie: on macOS use Preview, Tools, Annotate, Rectangle with a black fill, drag it over the cookie value, and save. On Windows use the Snip & Sketch annotation tools or any image editor. In Burp, the Proxy Match and Replace feature can replace the cookie value with a placeholder before the screenshot is taken.

**Method C, find/replace on raw text.** For HAR files and terminal transcripts, see the jq commands in section 4.

### Checklists before and after a screenshot

Before pressing Capture:

```
[ ] Network tab Headers panel closed or out of frame
[ ] Burp Request panel hidden behind the dragged divider
[ ] No "Copy as cURL" output visible on screen
[ ] DevTools Application > Storage > Cookies tab closed
[ ] Browser URL bar shows no session token in the query string
```

After capturing:

```
[ ] Open the screenshot at full resolution before saving
[ ] Search all visible text for your session cookie name; redact if present
[ ] Search literally for the first 6 characters of your cookie value; redact if present
[ ] Match the redaction discipline of the other PoC screenshots in the same engagement
```

## 3. PII black-bar protocol

When a PoC genuinely has to expose another user's data, for example showing a victim's email in an attacker session response during an IDOR demo, redact the actual PII even on private attachments.

Cover, on other users' data:

- First and last names, in full or in part
- Email addresses: cover the local part; the domain may stay if it does not identify
- Phone numbers: cover the last 7 digits; the country code may stay
- Physical addresses: cover everything below city level
- Dates of birth: cover the year; the month should be covered too
- Government IDs (SSN, passport): cover everything
- Profile photos / faces: black-bar the whole face
- Account IDs that can be correlated to a public profile

Leave visible, because it proves the bug rather than identifying the user:

- The fact that the field is returned (its JSON key name)
- The field's shape/type, for example `"first_name": "<REDACTED>"`
- Your own UID/email as the attacker session; this is what proves the cross-account nature
- The endpoint URL, request method, and trace ID

A correct IDOR PoC body:

```json
{"data":{"contact":{"first_name":"<REDACTED, real first name>","last_name":"<REDACTED, real last name>","email":"<REDACTED>@example.com","phone":"<REDACTED>"}}}
```

In screenshot form, black-bar each value and label it "REAL PII REDACTED" if there is room. In the report body, state the redaction explicitly, for example:

```markdown
## Proof of Concept

The screenshot below demonstrates the IDOR. The attacker session (uid 12345678)
successfully retrieves the victim's profile data (uid 99887766). **Real PII fields
in the response are masked with black rectangles to limit unauthorized exposure of
victim data, per responsible-disclosure hygiene.** The unredacted response is
available privately on request.
```

That sentence signals discipline to the triager and opens a clear path if they need the unredacted version for verification.

## 4. HAR file sanitization

A HAR file is a full JSON dump of network traffic, request and response bodies and headers included, so it carries whatever cookies, auth tokens, and PII were in flight.

How to create one: Chrome DevTools, Network tab, right-click the request list, "Save all as HAR with content".

Sanitize before attaching, with a reusable jq function:

```bash
sanitize_har() {
  local input="$1"
  local output="${1%.har}.sanitized.har"

  jq '
    .log.entries |= map(
      (.request.headers |= map(
        if .name | ascii_downcase | IN("cookie", "authorization", "x-csrf-token") then .value = "<REDACTED>" else . end
      )) |
      (.response.headers |= map(
        if .name | ascii_downcase | IN("set-cookie") then .value = "<REDACTED>" else . end
      )) |
      (.request.cookies |= map(.value = "<REDACTED>")) |
      (.response.cookies |= map(.value = "<REDACTED>"))
    )
  ' "$input" > "$output"

  echo "Sanitized: $output"
}
```

Usage: `sanitize_har /path/to/exported.har` produces `/path/to/exported.sanitized.har`.

Verify before attaching:

```bash
grep -i 'authn\|"cookie"\|authorization' /path/to/exported.sanitized.har | head -20
```

If your real cookie value still appears, the sanitization missed something; fix the jq filter for that specific field name.

If the HAR contains cross-account data, for example from an IDOR demo, also strip the victim's PII fields from response bodies by adding a `gsub` pattern matched to your captured data to the jq filter:

```jq
(.response.content.text |= (
  if . then
    (fromjson? // .) | tostring | gsub("real.first.name.example"; "<REDACTED>")
  else . end
))
```

## 4.5 Burp Suite project file and export sanitization

A Burp project file is not a single capture like a HAR. It holds the WHOLE engagement: Proxy history and a site map of every host visited (not just the target), session cookies and Authorization headers in every saved request, other users' PII in response bodies, Repeater/Intruder tabs holding live tokens, and comments that can name accounts and emails.

- NEVER attach a raw project file to a report: it is not human-readable, so redaction inside it cannot be verified, and redaction that cannot be checked is not redaction.
- Export only the PoC items: select the specific requests in Proxy history or the Repeater tab and save just those items (or copy the request/response pairs as text).
- Treat exports like a HAR (section 4): if a body is base64-encoded, that is encoding, not redaction; the Cookie/Authorization values are still there until stripped.
- If a handoff genuinely needs project state (a teammate continuing the test, not a report attachment): make a trimmed copy. Delete every out-of-scope host from the site map and every unrelated item from Proxy history, clear Intruder results and account-naming comments, and save it as a new file.
- Verify before attaching: decode the base64 in the export and search for the first 6 characters of your own cookie value; it must NOT appear. List every host in the export; only target hosts may be present. For a trimmed copy, reopen the saved file and list the site map hosts again.

## 5. Burp Suite screenshot hygiene

**Repeater (single request demo):** the Cookie header sits on its own line in the request panel. Drag the panel divider down until everything below the request/target line is hidden, or temporarily delete the Cookie header text from the Repeater panel before the screenshot (the originally captured request is unaffected) and restore it afterwards. Capture only the response panel that shows the bug-proving JSON/HTML.

**Intruder Results (rate limit / brute force demo):** the Results window is the strongest evidence for a rate-limit finding. After the attack finishes, drag the horizontal divider between the Results table and the Request/Response panel down until only the table is visible. Screenshot only the `Request#`, `Payload`, `Status code`, `Response received`, and `Length` columns. Do not include the Request/Response sub-panel; that is where the cookies live.

**Proxy HTTP history:** almost never the right screenshot, because it shows full request/response pairs, cookies included. Use Repeater for demos.

**Scanner:** the Issues panel on the Scanner tab is generally safe to screenshot because it shows finding summaries without request bodies. Click into a specific finding only after its evidence is redacted.

## 6. Chrome DevTools Console PoC pattern

The basic clean pattern:

```js
fetch('/api/endpoint', {
  method: 'POST',
  headers: {'content-type': 'application/json'},
  credentials: 'include',  // cookie sent automatically, never appears in the code
  body: JSON.stringify({ /* your payload */ })
}).then(r => r.json()).then(j => console.log("LABEL:", JSON.stringify(j)))
```

Why this pattern is clean: `credentials: 'include'` means the browser sends the cookie, your code never names it, and it never shows in a screenshot. `console.log("LABEL:", ...)` produces a labeled output line that is easy to find in the screenshot. `JSON.stringify(j)` formats the response on one line so it crops tightly.

For multi-step PoCs (verify before, change, verify after, revert), clear the console between calls so each screenshot shows one call and one response: `Cmd+K` on Mac, `Ctrl+L` on Windows/Linux. Take the screenshot as soon as the response prints; do not wait for irrelevant framework warnings to appear.

For long responses, log a summary so the screenshot stays readable:

```js
fetch('/api/endpoint', { /* ... */ })
  .then(r => r.json())
  .then(j => {
    console.log("RESPONSE SHAPE:", Object.keys(j.data || {}));
    console.log("CRITICAL FIELD:", j.data?.victim_id, j.data?.email);
  })
```

Allow-pasting reminder: Chrome blocks pasting into the DevTools Console as an anti self-XSS protection. Type the literal phrase `allow pasting` once at the start of each session, and do it before taking the "PoC running" screenshot so the warning text is not captured with it.

## 7. Screenshot capture order discipline

For a state-changing finding, the canonical pattern is 5 screenshots:

1. **Verify the starting state:** for example `verify_password("current")` returns true. Proves you know the initial state.
2. **The bug itself:** for example `update_password(...)` succeeds without step-up. The most important screenshot.
3. **Verify after, negative:** the old password now returns false. Proves the change took effect.
4. **Verify after, positive:** the new password returns true. Proves the new credential is active.
5. **Out-of-band side effect:** a screenshot of the inbox showing whether a notification email arrived. Proves the presence or absence of a passive defense.

File naming convention, numbered, descriptive, hyphen-separated:

```
{finding-#}-step{step-#}-{description}.png

04-step1-verify-true-before.png
04-step2-update-password-no-stepup.png
04-step3-verify-false-after.png
04-step4-verify-true-new-pw.png
04-step5-inbox-notification-check.png
```

In the report body, refer to each file by name and mark which one is the bug. On timing: take every screenshot in one sitting, never across sessions, because differing browser sizes and mid-session cookie values confuse triagers. Avoid reloading the page between screenshots if you can, because a reload regenerates cookies and can invalidate an earlier capture.

## 8. Post-submission hygiene

After you press Submit:

1. **Rotate the test account credentials:** log out of the target and log back in (this rotates the session cookie, so any cookie that appeared in a screenshot is now dead), then change the password to a fresh value used nowhere else.
2. **Keep unredacted artifacts privately:** store the original HAR and screenshots only in a local folder that only you can access. A triager may ask for them during verification. Never send unredacted artifacts by email; use the platform's private attachment system on the same submission thread.
3. **Do not publicize the finding:** program confidentiality generally covers unresolved and resolved issues alike. Do not write tweets, blog posts, or forum discussions until the program explicitly allows it.
4. **Audit local artifacts periodically:** every quarter, sweep your research folder and Downloads for HARs and screenshots from old engagements. Move them to a proper encrypted archive or delete them. Bug bounty artifacts are sensitive, pile up fast, and become a liability.

## 9. Scope of this skill

This skill covers only the redaction, sanitization, and hygiene layer between "I have evidence" and "I attach it to the platform". It does not decide what evidence must be captured (that belongs to triage validation and report writing), does not teach how to demonstrate an exploit (that belongs to the payload arsenal), and does not cover asset discovery (that belongs to recon). The natural pipeline: triage validation decides what evidence is needed, this skill cleans it, then report writing assembles it into the destination platform's template.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma (elementalsouls/Claude-BugHunter), MIT license, rewritten into this skill format. The Burp Suite project file sanitization section (4.5) was folded from the same source and hardened in production use.
