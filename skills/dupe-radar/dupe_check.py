#!/usr/bin/env python3
"""dupe_check.py: Dupe Radar pre-check for bug bounty findings.

Checks, BEFORE deep validation and BEFORE reporting, whether a finding is
already known: published GitHub advisories (repo + global), vendor
known-issues files, LESSONS.md, the target workspace, and the local
disclosed-reports corpora.

Usage:
  python3 dupe_check.py --target mytarget --repo owner/project \
      --keywords "range slicing"
  python3 dupe_check.py --target mytarget --keywords "graphql authorization" \
      --workspace ./hunt/mytarget
  python3 dupe_check.py --target foo --ecosystem npm --package lodash \
      --keywords "prototype pollution"

Stdlib only. Unauthenticated GitHub API (60 req/h): this tool makes at
most 2 API requests per run. Always exits 0 with a markdown report (to
stdout and saved under reports/) unless argument parsing fails; failed
sources are marked FAILED in the report instead of aborting the run.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

HOME = os.path.expanduser("~")
BOUNTY_DIR = os.environ.get("DUPE_RADAR_BOUNTY_DIR", os.path.join(HOME, "bugbounty"))
TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(TOOL_DIR, "reports")
HTTP_TIMEOUT = 20
GREP_TIMEOUT = 90
MAX_RAW_HITS = 2000      # raw grep lines captured before scoring
MAX_SHOWN_HITS = 15      # hits displayed per local source


# ---------------------------------------------------------------- helpers

def keyword_match(text, keywords, phrase):
    """Return (set of matched keyword tokens, phrase_matched_bool)."""
    if not text:
        return set(), False
    low = text.lower()
    matched = {k for k in keywords if k in low}
    phrase_hit = bool(phrase) and len(keywords) > 1 and phrase in low
    return matched, phrase_hit


def http_get_json(url):
    """GET JSON from GitHub API. Returns (data, error_string_or_None).

    Uses GITHUB_TOKEN / GH_TOKEN from the environment when present
    (authenticated: 5000 req/h and wider advisory access). The token is
    never printed or written anywhere.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "dupe-radar/1.0 (bug-bounty pre-check)",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", "replace")), None
    except urllib.error.HTTPError as e:
        hint = ""
        if e.code == 403:
            hint = " (rate limit or forbidden)"
        elif e.code == 404:
            if os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"):
                hint = (" (authenticated, but this repo does not publish "
                        "advisories via the repo advisory endpoint: the "
                        "global advisory DB and local sources still apply)")
            else:
                hint = (" (GitHub does not serve repo advisory lists to "
                        "unauthenticated callers for most repos: this source "
                        "needs an authenticated token; other sources still run)")
        return None, f"HTTP {e.code}{hint}"
    except Exception as e:  # URLError, timeout, JSON errors
        return None, f"{type(e).__name__}: {e}"


def grep_source(label, paths, pattern, include_globs=None):
    """Run grep -rniE over paths. Returns (hits, error_or_None).

    hits: list of dicts {file, line, text}
    """
    existing = [p for p in paths if os.path.exists(p)]
    if not existing:
        return [], "no matching paths on disk"
    cmd = ["grep", "-rniE", "--no-messages",
           "--exclude-dir=.git", "--exclude-dir=node_modules"]
    for g in include_globs or []:
        cmd.append(f"--include={g}")
    cmd += ["-e", pattern, "--"] + existing
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=GREP_TIMEOUT
        )
    except subprocess.TimeoutExpired:
        return [], f"grep timed out after {GREP_TIMEOUT}s"
    except Exception as e:
        return [], f"{type(e).__name__}: {e}"
    hits = []
    seen = set()
    for raw in proc.stdout.splitlines():
        # format: path:lineno:content  (paths themselves contain no ':')
        m = re.match(r"^(.*?):(\d+):(.*)$", raw)
        if not m:
            continue
        text = m.group(3).strip()[:300]
        # collapse identical copies of the same corpus stored twice on disk
        dedupe_key = (os.path.basename(m.group(1)), int(m.group(2)), text)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        hits.append(
            {"file": m.group(1), "line": int(m.group(2)), "text": text}
        )
        if len(hits) >= MAX_RAW_HITS:
            break
    return hits, None


def find_disclosed_dirs():
    """Locate disclosed-reports corpora under BOUNTY_DIR (bounded depth)."""
    roots = []
    base = BOUNTY_DIR
    for dirpath, dirnames, _filenames in os.walk(base):
        depth = dirpath[len(base):].count(os.sep)
        if depth > 4:
            dirnames[:] = []
            continue
        for d in list(dirnames):
            if "disclosed" in d.lower():
                roots.append(os.path.join(dirpath, d))
    return sorted(set(roots))


# ---------------------------------------------------------------- checks

def check_repo_advisories(repo, keywords, phrase):
    url = f"https://api.github.com/repos/{repo}/advisories?per_page=100"
    data, err = http_get_json(url)
    if err:
        return [], err
    items = []
    for adv in data or []:
        text = " ".join(
            filter(None, [adv.get("summary"), adv.get("description")])
        )
        matched, phrase_hit = keyword_match(text, keywords, phrase)
        items.append(
            {
                "id": adv.get("ghsa_id") or adv.get("cve_id") or "?",
                "cve": adv.get("cve_id"),
                "title": adv.get("summary") or "(no summary)",
                "severity": adv.get("severity") or "?",
                "state": adv.get("state") or "?",
                "published": (adv.get("published_at") or "")[:10],
                "url": adv.get("html_url") or "",
                "matched": matched,
                "phrase": phrase_hit,
            }
        )
    items.sort(key=lambda i: (-len(i["matched"]), not i["phrase"]))
    return items, None


def check_global_advisories(ecosystem, package, keywords, phrase):
    params = {"per_page": "100"}
    if package:
        params["affects"] = package
    if ecosystem:
        params["ecosystem"] = ecosystem
    url = "https://api.github.com/advisories?" + urllib.parse.urlencode(params)
    data, err = http_get_json(url)
    if err:
        return [], err
    items = []
    for adv in data or []:
        text = " ".join(
            filter(None, [adv.get("summary"), adv.get("description")])
        )
        matched, phrase_hit = keyword_match(text, keywords, phrase)
        vulns = adv.get("vulnerabilities") or []
        pkgs = ", ".join(
            sorted(
                {
                    (v.get("package") or {}).get("name", "")
                    for v in vulns
                    if (v.get("package") or {}).get("name")
                }
            )
        )
        items.append(
            {
                "id": adv.get("ghsa_id") or adv.get("cve_id") or "?",
                "cve": adv.get("cve_id"),
                "title": adv.get("summary") or "(no summary)",
                "severity": adv.get("severity") or "?",
                "published": (adv.get("published_at") or "")[:10],
                "url": adv.get("html_url") or "",
                "packages": pkgs,
                "matched": matched,
                "phrase": phrase_hit,
            }
        )
    items.sort(key=lambda i: (-len(i["matched"]), not i["phrase"]))
    return items, None


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(
        description="Dupe Radar: check whether a bug bounty finding is already known."
    )
    ap.add_argument("--target", required=True, help="target name/slug")
    ap.add_argument("--repo", help="GitHub repo as owner/name")
    ap.add_argument("--ecosystem", help="package ecosystem (npm, pip, go, ...)")
    ap.add_argument("--package", help="package name for global advisory lookup")
    ap.add_argument("--keywords", default="",
                    help='finding keywords, space separated, e.g. "range slicing"')
    ap.add_argument("--workspace",
                    help="target workspace dir to grep (e.g. ./hunt/<slug>)")
    args = ap.parse_args()

    keywords = [k.lower() for k in args.keywords.split() if k.strip()]
    phrase = " ".join(keywords)
    now = datetime.now()
    stamp = now.strftime("%Y%m%d-%H%M")

    sources = {}   # label -> status string
    findings = []  # (strength, kind, title, ref) strength: 3 strong, 2 medium, 1 weak

    def note_strength(item_matched, item_phrase, kind, title, ref):
        n = len(item_matched)
        if keywords and (n >= 2 or item_phrase or (len(keywords) == 1 and n == 1)):
            findings.append((3, kind, title, ref))
        elif n >= 1:
            findings.append((2, kind, title, ref))

    lines = []
    lines.append(f"# Dupe Radar: {args.target}")
    lines.append("")
    lines.append(f"- Date: {now.strftime('%Y-%m-%d %H:%M')} (local)")
    if args.repo:
        lines.append(f"- Repo: `{args.repo}`")
    if args.ecosystem or args.package:
        lines.append(
            f"- Package: `{args.package or '-'}` ecosystem: `{args.ecosystem or '-'}`"
        )
    lines.append(f"- Keywords: {', '.join(keywords) if keywords else '(none)'}")
    if args.workspace:
        lines.append(f"- Workspace grepped: `{args.workspace}`")
    lines.append("")

    # ---- (a) repo advisories
    repo_items = []
    if args.repo:
        repo_items, err = check_repo_advisories(args.repo, keywords, phrase)
        sources["GitHub repo advisories"] = (
            f"OK ({len(repo_items)} advisories)" if not err else f"FAILED: {err}"
        )
        lines.append(f"## GitHub advisories: repo {args.repo}")
        if err:
            lines.append(f"Source FAILED: {err}")
        elif not repo_items:
            lines.append("No published advisories for this repo.")
        else:
            for it in repo_items:
                mk = ", ".join(sorted(it["matched"])) or "-"
                lines.append(
                    f"- **{it['id']}**"
                    + (f" / {it['cve']}" if it["cve"] else "")
                    + f" [{it['severity']}, {it['state']}, {it['published']}] "
                    f"{it['title']}: {it['url']} "
                    f"(keywords matched: {mk}"
                    + (", PHRASE" if it["phrase"] else "")
                    + ")"
                )
                note_strength(it["matched"], it["phrase"], "repo advisory",
                              it["title"], it["url"] or it["id"])
        lines.append("")
    else:
        sources["GitHub repo advisories"] = "SKIPPED (no --repo)"

    # ---- (b) global advisories
    global_items = []
    if args.package or args.ecosystem or keywords:
        global_items, err = check_global_advisories(
            args.ecosystem, args.package, keywords, phrase
        )
        sources["GitHub global advisories"] = (
            f"OK ({len(global_items)} advisories)" if not err else f"FAILED: {err}"
        )
        lines.append("## GitHub global advisories")
        if err:
            lines.append(f"Source FAILED: {err}")
        elif not global_items:
            lines.append("No advisories returned for this query.")
        else:
            shown = 0
            weak = 0
            target_slug = re.sub(r"[^a-z0-9]+", "", args.target.lower())
            for it in global_items:
                # Product link: the advisory's affected packages name the
                # target itself: that is a real component match. Without a
                # product link, keyword overlap with a random recent advisory
                # (different product entirely) is class noise: list it for
                # human review when strong, but never score it.
                product_linked = bool(args.package) or (
                    target_slug
                    and target_slug in re.sub(r"[^a-z0-9]+", "",
                                              (it["packages"] or "").lower())
                )
                if not product_linked:
                    if len(it["matched"]) >= 2 or it["phrase"]:
                        pass  # strong class overlap: show, unscored
                    elif it["matched"]:
                        weak += 1
                        continue
                    else:
                        continue
                mk = ", ".join(sorted(it["matched"])) or "-"
                lines.append(
                    f"- **{it['id']}**"
                    + (f" / {it['cve']}" if it["cve"] else "")
                    + f" [{it['severity']}, {it['published']}] {it['title']}: "
                    f"{it['url']} (packages: {it['packages'] or '-'}; "
                    f"keywords matched: {mk}"
                    + (", PHRASE" if it["phrase"] else "")
                    + ("" if product_linked else "; different product: unscored")
                    + ")"
                )
                shown += 1
                if product_linked:
                    # the target's own package is listed as affected
                    if len(it["matched"]) >= 1 or it["phrase"]:
                        note_strength(it["matched"], it["phrase"],
                                      "global advisory", it["title"],
                                      it["url"] or it["id"])
                    else:
                        findings.append((2, "global advisory (package affected)",
                                         it["title"], it["url"] or it["id"]))
                if shown >= 25:
                    lines.append(f"- … ({len(global_items) - shown} more not shown)")
                    break
            if weak:
                lines.append(
                    f"({weak} further recent advisor(ies) matched only a single "
                    "generic keyword: treated as noise, not scored.)"
                )
            if shown == 0:
                lines.append(
                    f"{len(global_items)} recent advisories fetched, none match the keywords meaningfully."
                )
        lines.append("")
    else:
        sources["GitHub global advisories"] = "SKIPPED (no --package/--ecosystem/--keywords)"

    # ---- (c) local grep
    lines.append("## Local corpus")
    if not keywords:
        sources["Local grep"] = "SKIPPED (no --keywords)"
        lines.append("Skipped: no keywords given.")
    else:
        pattern = "|".join(re.escape(k) for k in keywords)
        grep_specs = []

        known = []
        if os.path.isdir(BOUNTY_DIR):
            for entry in sorted(os.listdir(BOUNTY_DIR)):
                sub = os.path.join(BOUNTY_DIR, entry)
                if os.path.isdir(sub):
                    for f in sorted(os.listdir(sub)):
                        if f.lower().startswith("known-issues"):
                            known.append(os.path.join(sub, f))
        grep_specs.append(("vendor known-issues files", known, None))

        lessons = os.path.join(BOUNTY_DIR, "LESSONS.md")
        grep_specs.append(("LESSONS.md", [lessons], None))

        if args.workspace:
            ws = os.path.expanduser(args.workspace)
            grep_specs.append(("target workspace", [ws],
                               ["*.md", "*.txt", "*.json"]))

        disclosed = find_disclosed_dirs()
        grep_specs.append(("disclosed-reports corpora", disclosed,
                           ["*.md", "*.txt", "*.json"]))

        any_err = []
        for label, paths, globs in grep_specs:
            hits, err = grep_source(label, paths, pattern, globs)
            if err:
                any_err.append(f"{label}: {err}")
                lines.append(f"### {label}: FAILED ({err})")
                continue
            # score each hit by distinct keyword coverage on that line
            scored = []
            for h in hits:
                matched, phrase_hit = keyword_match(h["text"], keywords, phrase)
                scored.append((h, matched, phrase_hit))
            scored.sort(key=lambda t: (-len(t[1]), not t[2]))
            lines.append(f"### {label}: {len(hits)} hit(s)")
            for h, matched, phrase_hit in scored[:MAX_SHOWN_HITS]:
                rel = h["file"].replace(HOME, "~")
                lines.append(f"- `{rel}:{h['line']}`: {h['text']}")
                if label in ("vendor known-issues files",):
                    note_strength(matched, phrase_hit, "known-issues",
                                  h["text"][:100], f"{rel}:{h['line']}")
                elif label in ("target workspace", "LESSONS.md"):
                    # our own notes mentioning it: weaker signal (may be our
                    # own seed text), MEDIUM at best
                    if len(matched) >= 2 or phrase_hit:
                        findings.append((2, label, h["text"][:100],
                                         f"{rel}:{h['line']}"))
                else:  # disclosed corpora: same class reported before
                    if len(matched) >= 2 or phrase_hit:
                        findings.append((2, "disclosed report", h["text"][:100],
                                         f"{rel}:{h['line']}"))
            lines.append("")
        sources["Local grep"] = (
            "OK" if not any_err else "PARTIAL: " + "; ".join(any_err)
        )

    # ---- verdict
    strong = [f for f in findings if f[0] == 3]
    medium = [f for f in findings if f[0] == 2]
    if strong:
        verdict = "HIGH"
    elif medium:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"

    lines.append("## Sources")
    for label, status in sources.items():
        lines.append(f"- {label}: {status}")
    lines.append("")
    lines.append("## Verdict")
    top = (strong + medium)[:5]
    if top:
        lines.append("Top matching items:")
        for _s, kind, title, ref in top:
            lines.append(f"- [{kind}] {title}: {ref}")
    else:
        lines.append("No meaningful overlap found in the checked sources.")
    if not keywords:
        lines.append(
            "Note: no keywords were given, so overlap scoring is limited: "
            "rerun with --keywords for a meaningful verdict."
        )
    lines.append("")
    lines.append(f"DUPE-RISK: {verdict}")
    report = "\n".join(lines) + "\n"

    os.makedirs(REPORTS_DIR, exist_ok=True)
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "-", args.target).strip("-") or "target"
    out_path = os.path.join(REPORTS_DIR, f"{safe_target}-{stamp}.md")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(report)

    sys.stdout.write(report)
    sys.stderr.write(f"\n[dupe-radar] report saved to {out_path}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
