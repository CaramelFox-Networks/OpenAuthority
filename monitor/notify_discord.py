#!/usr/bin/env python3
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Post a monitor run's result to a Discord webhook.

Reads the JSON report oa_monitor.py wrote (--report) and the monitor's exit
code, and posts:

  * every run that FAILED a check, listing the failures;
  * a run that could not fetch the data (exit 2), once until that changes;
  * new or changed warnings (a warning that persists is not repeated);
  * recovery, when a failing or erroring monitor passes again;
  * with --daily-summary, one summary per UTC day (also a sign of life).

A small memory file (--memory) remembers the last status, warnings and summary
date between runs. The webhook URL comes from the DISCORD_WEBHOOK_URL
environment variable, so it never appears in command lines or logs. Without
it, nothing is posted. Notification problems never fail the run: this script
always exits 0.

Standard library only, like the monitor's own checks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Optional

RED, AMBER, GREEN, BLUE, GREY = 0xED4245, 0xFEE75C, 0x57F287, 0x5865F2, 0x99AAB5
USER_AGENT = "openauthority-monitor/1 (+https://github.com/CaramelFox-Networks/OpenAuthority)"
FACTS = (("tree_size", "Log size"), ("release_checkpoint", "Release checkpoint"),
         ("dnssec_validation", "DNSSEC"), ("release_dnssec", "Release CAs by DNSSEC"),
         ("previous_tree_size", "Previous size"), ("rekor_skew", "Rekor skew"))


def escape(text: str) -> str:
    """Show report text as text: no Markdown, links or mentions."""
    return re.sub(r"([\\`*_~|>#\-\[\]()<!@:])", r"\\\1", text)


def status_of(report: Optional[dict], code: int) -> str:
    if code == 1 or (report or {}).get("failed", 0):   # (without a report: it stopped on what it found)
        return "fail"
    if code == 2 or report is None:
        return "error"
    if report.get("warnings", 0):
        return "warn"
    return "pass"


def checks(report: Optional[dict], failing: bool) -> list[dict]:
    """The failed checks (failing=True) or the warnings (failing=False)."""
    return [c for c in (report or {}).get("checks", [])
            if not c.get("ok") and bool(c.get("warn_only")) != failing]


def describe(cs: list[dict], new: frozenset = frozenset(), limit: int = 3800) -> str:
    lines = []
    for c in cs:
        mark = "🆕 " if f"{c['section']}: {c['label']}" in new else ""
        line = f"• {mark}**{escape(c['section'])}**: {escape(c['label'])}"
        if c.get("detail"):
            line += f": {escape(str(c['detail'])[:300])}"
        lines.append(line)
    text = "\n".join(lines)
    return text if len(text) <= limit else text[:limit - 2] + "\n…"


def facts_fields(report: Optional[dict]) -> list[dict]:
    facts = (report or {}).get("facts", {})
    # (short enough that these and a description fit in one message: at most 6,000 characters)
    return [{"name": name, "value": escape(str(facts[key]))[:200], "inline": True}
            for key, name in FACTS if facts.get(key) not in (None, "")]


def run_link() -> Optional[str]:
    server, repo, run = (os.environ.get(k) for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    return f"{server}/{repo}/actions/runs/{run}" if server and repo and run else None


def plan(report: Optional[dict], code: int, memory: dict, today: str, daily_summary: bool,
         name: str) -> tuple[list[dict], dict]:
    """The embeds to post for this run, and the memory to keep."""
    status = status_of(report, code)
    previous = memory.get("status")
    warnings = sorted(f"{c['section']}: {c['label']}" for c in checks(report, failing=False))
    new_warnings = frozenset(warnings) - frozenset(memory.get("warnings", []))
    url = run_link()
    out = []

    def embed(title: str, color: int, description: str = "", fields: Optional[list] = None) -> dict:
        e = {"title": title, "color": color, "footer": {"text": name},
             "timestamp": datetime.now(timezone.utc).isoformat()}
        if description:
            e["description"] = description
        if fields:
            e["fields"] = fields
        if url:
            e["url"] = url
        return e

    if status == "fail":
        failed = checks(report, failing=True)
        out.append(embed(f"🚨 Monitor: {len(failed)} check(s) FAILED", RED,
                         describe(failed) or "The monitor exited with a failure.", facts_fields(report)))
    elif status == "error" and previous != "error":
        missing = "\n".join(f"• {escape(str(u)[:300])}" for u in (report or {}).get("unfetched", []))
        out.append(embed("🛑 Monitor could not fetch what it checks", GREY,
                         ("The run could not fetch the data it checks (exit 2). This says nothing about the log "
                          "itself; see the run for the error.\n" + missing).strip()[:3800]))
    if status in ("pass", "warn") and previous in ("fail", "error"):
        out.append(embed("✅ Monitor recovered: every check passes", GREEN, fields=facts_fields(report)))
    if status != "error" and new_warnings:
        out.append(embed("⚠️ Monitor warning", AMBER,
                         describe(checks(report, failing=False), new=new_warnings)))
    if daily_summary and status != "error" and memory.get("summary_date") != today:
        total = len((report or {}).get("checks", []))
        passed = total - (report or {}).get("failed", 0) - (report or {}).get("warnings", 0)
        out.append(embed(f"📊 Daily monitor summary: {passed}/{total} checks passed", BLUE,
                         fields=facts_fields(report)))
        memory = {**memory, "summary_date": today}

    keep = {**memory, "status": status}
    if status != "error":
        keep["warnings"] = warnings
    return out, keep


def post(webhook: str, embeds: list[dict], opener: Callable = urllib.request.urlopen,
         sleep: Callable = time.sleep) -> None:
    # One embed for each message: Discord refuses a message whose embeds have more than 6,000 characters together
    for e in embeds:
        try:
            post_one(webhook, e, opener, sleep)
        except urllib.error.HTTPError as err:
            if err.code != 400:
                raise
            # It refused what the message says. That there is something to see must arrive all the same
            post_one(webhook, {**{k: e[k] for k in ("title", "color", "url") if k in e},
                               "description": "The details could not be posted; see the run."}, opener, sleep)


def post_one(webhook: str, embed: dict, opener: Callable, sleep: Callable) -> None:
    body = json.dumps({"embeds": [embed], "allowed_mentions": {"parse": []}}).encode()
    req = urllib.request.Request(webhook, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with opener(req, timeout=15):
            pass
    except urllib.error.HTTPError as e:
        if e.code != 429:
            raise
        # Discord says how long to wait; wait at most 5 seconds and try once more.
        try:
            wait = float(json.loads(e.read() or b"{}").get("retry_after", 1))
        except (ValueError, AttributeError):
            wait = 1.0
        sleep(min(wait, 5))
        with opener(req, timeout=15):
            pass


def load_json(path: Optional[str]) -> Optional[Any]:
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def main(argv: Optional[list[str]] = None, opener: Callable = urllib.request.urlopen) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--report", required=True, help="the JSON report oa_monitor.py wrote")
    ap.add_argument("--exit-code", type=int, required=True, help="oa_monitor.py's exit code")
    ap.add_argument("--memory", required=True, help="file remembering the last status between runs")
    ap.add_argument("--daily-summary", action="store_true", help="also post one summary per UTC day")
    ap.add_argument("--name", default="OpenAuthority monitor", help="shown in each message's footer")
    args = ap.parse_args(argv)

    report = load_json(args.report)
    memory = load_json(args.memory) or {}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    embeds, keep = plan(report, args.exit_code, memory, today, args.daily_summary, args.name)

    webhook = os.environ.get("DISCORD_WEBHOOK_URL")
    if not webhook:
        print("DISCORD_WEBHOOK_URL is not set: nothing posted")
    elif embeds:
        try:
            post(webhook, embeds, opener)
            print(f"posted {len(embeds)} alert(s) to Discord")
        except (urllib.error.URLError, OSError) as e:
            print(f"::warning::Discord notification failed: {e}", file=sys.stderr)
            return 0   # don't record what wasn't delivered; the next run tries again
    else:
        print("nothing new to post")
    with open(args.memory, "w", encoding="utf-8") as f:
        json.dump(keep, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
