# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for notify_discord.py: what is posted when, and how it is delivered."""

import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import notify_discord as N  # noqa: E402

TODAY = "2026-11-30"


def report(failed=(), warned=(), passed=3, facts=None):
    checks = [{"section": "S", "label": f"ok {i}", "ok": True, "detail": "", "warn_only": False} for i in range(passed)]
    checks += [{"section": "Log", "label": l, "ok": False, "detail": d, "warn_only": False} for l, d in failed]
    checks += [{"section": "Epochs", "label": l, "ok": False, "detail": d, "warn_only": True} for l, d in warned]
    return {"facts": facts if facts is not None else {"tree_size": 400, "dnssec_validation": "2 proven"},
            "checks": checks, "failed": len(failed), "warnings": len(warned)}


def titles(embeds):
    return [e["title"] for e in embeds]


class Planning(unittest.TestCase):
    def plan(self, rep, code, memory=None, daily=False):
        return N.plan(rep, code, memory or {}, TODAY, daily, "Test monitor")

    def test_a_clean_run_posts_nothing(self):
        embeds, keep = self.plan(report(), 0)
        self.assertEqual(embeds, [])
        self.assertEqual(keep, {"status": "pass", "warnings": []})

    def test_failures_are_posted_every_run(self):
        rep = report(failed=[("Leaf hash matches", "3: [1, 2, 3]")])
        for memory in ({}, {"status": "fail"}):
            embeds, keep = self.plan(rep, 1, memory)
            self.assertEqual(titles(embeds), ["🚨 Monitor: 1 check(s) FAILED"])
            self.assertIn("**Log**: Leaf hash matches: 3\\: \\[1, 2, 3\\]", embeds[0]["description"])
            self.assertEqual(embeds[0]["fields"][0], {"name": "Log size", "value": "400", "inline": True})
            self.assertEqual(keep["status"], "fail")

    def test_a_failing_exit_code_without_failed_checks_still_alerts(self):
        embeds, _ = self.plan(report(), 1)
        self.assertEqual(embeds[0]["description"], "The monitor exited with a failure.")

    def test_fetch_errors_are_posted_once(self):
        embeds, keep = self.plan(None, 2, {"status": "pass", "warnings": ["Epochs: x"]})
        self.assertEqual(titles(embeds), ["🛑 Monitor could not fetch the log"])
        self.assertEqual(keep, {"status": "error", "warnings": ["Epochs: x"]})   # warnings kept for later
        self.assertEqual(self.plan(None, 2, keep)[0], [])
        # A missing report counts as a fetch problem whatever the exit code
        self.assertEqual(N.status_of(None, 0), "error")

    def test_recovery_is_posted(self):
        for previous in ("fail", "error"):
            embeds, _ = self.plan(report(), 0, {"status": previous, "warnings": []})
            self.assertEqual(titles(embeds), ["✅ Monitor recovered: every check passes"])

    def test_warnings_are_posted_when_they_change(self):
        rep = report(warned=[("Index complete", "3 missing")])
        embeds, keep = self.plan(rep, 0, {"status": "pass", "warnings": []})
        self.assertEqual(titles(embeds), ["⚠️ Monitor warning"])
        self.assertIn("🆕 **Epochs**", embeds[0]["description"])
        self.assertEqual(keep, {"status": "warn", "warnings": ["Epochs: Index complete"]})
        # The same warning next run: nothing
        self.assertEqual(self.plan(rep, 0, keep)[0], [])
        # A second warning: posted, only the new one marked
        rep2 = report(warned=[("Index complete", "3 missing"), ("Newer entries", "1")])
        embeds, _ = self.plan(rep2, 0, keep)
        self.assertIn("• **Epochs**: Index complete", embeds[0]["description"])
        self.assertIn("🆕 **Epochs**: Newer entries", embeds[0]["description"])

    def test_daily_summary_once_a_day(self):
        embeds, keep = self.plan(report(warned=[("w", "")]), 0, {"status": "warn", "warnings": ["Epochs: w"]}, daily=True)
        self.assertEqual(titles(embeds), ["📊 Daily monitor summary: 3/4 checks passed"])
        self.assertEqual(keep["summary_date"], TODAY)
        self.assertEqual(self.plan(report(), 0, keep, daily=True)[0], [])
        # Not on a fetch error
        self.assertEqual(self.plan(None, 2, {"status": "error"}, daily=True)[0], [])

    def test_messages_link_to_the_run_and_carry_the_name(self):
        env = {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "9"}
        with mock.patch.dict(os.environ, env):
            embeds, _ = self.plan(report(failed=[("x", "")]), 1)
        self.assertEqual(embeds[0]["url"], "https://github.com/o/r/actions/runs/9")
        self.assertEqual(embeds[0]["footer"], {"text": "Test monitor"})
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertNotIn("url", self.plan(report(failed=[("x", "")]), 1)[0][0])

    def test_report_text_is_escaped_and_bounded(self):
        rep = report(failed=[(f"[click](https://evil) @everyone {i}", "d" * 500) for i in range(40)], facts={})
        embeds, _ = self.plan(rep, 1)
        d = embeds[0]["description"]
        self.assertIn("\\[click\\]\\(https\\://evil\\) \\@everyone", d)
        self.assertLessEqual(len(d), 3800)
        self.assertTrue(d.endswith("…"))
        self.assertNotIn("fields", embeds[0])   # no facts, no fields


class Delivery(unittest.TestCase):
    def opener(self, *outcomes):
        calls = []

        def open_(req, timeout):
            calls.append(json.loads(req.data))
            o = outcomes[min(len(calls) - 1, len(outcomes) - 1)]
            if isinstance(o, Exception):
                raise o
            return mock.MagicMock()
        return open_, calls

    def http_error(self, code, body=b""):
        return urllib.error.HTTPError("https://hook", code, "err", {}, io.BytesIO(body))

    def test_batches_ten_embeds_per_message_with_no_mentions(self):
        open_, calls = self.opener(None)
        N.post("https://hook", [{"title": str(i), "url": "https://run"} for i in range(13)], open_)
        self.assertEqual([len(c["embeds"]) for c in calls], [10, 3])
        self.assertEqual(calls[0]["allowed_mentions"], {"parse": []})
        # One shared url would make Discord merge the embeds into one card
        self.assertEqual([["url" in e for e in c["embeds"]] for c in calls],
                         [[True] + [False] * 9, [True, False, False]])

    def test_rate_limit_waits_and_retries_once(self):
        sleeps = []
        open_, calls = self.opener(self.http_error(429, b'{"retry_after": 9}'), None)
        N.post("https://hook", [{"title": "x"}], open_, sleeps.append)
        self.assertEqual((len(calls), sleeps), (2, [5]))
        open_, calls = self.opener(self.http_error(429, b"not json"), None)
        N.post("https://hook", [{"title": "x"}], open_, sleeps.append)
        self.assertEqual(sleeps[-1], 1.0)
        open_, _ = self.opener(self.http_error(429, b"{}"))
        with self.assertRaises(urllib.error.HTTPError):
            N.post("https://hook", [{"title": "x"}], open_, lambda s: None)

    def test_other_errors_are_raised(self):
        open_, _ = self.opener(self.http_error(400))
        with self.assertRaises(urllib.error.HTTPError):
            N.post("https://hook", [{"title": "x"}], open_)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.report = os.path.join(self.dir.name, "report.json")
        self.memory = os.path.join(self.dir.name, "memory.json")

    def write(self, path, data):
        with open(path, "w", encoding="utf-8") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))

    def memory_now(self):
        with open(self.memory, encoding="utf-8") as f:
            return json.load(f)

    def main(self, code, env=None, opener=None):
        out = io.StringIO()
        with mock.patch.dict(os.environ, env or {}, clear=True), \
             mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", out):
            rc = N.main(["--report", self.report, "--exit-code", str(code), "--memory", self.memory,
                         "--daily-summary"], opener or (lambda req, timeout: mock.MagicMock()))
        return rc, out.getvalue()

    def test_without_a_webhook_nothing_is_posted_but_memory_is_kept(self):
        self.write(self.report, report())
        rc, out = self.main(0)
        self.assertEqual(rc, 0)
        self.assertIn("DISCORD_WEBHOOK_URL is not set", out)
        self.assertEqual(self.memory_now()["status"], "pass")

    def test_posts_and_remembers(self):
        self.write(self.report, report(failed=[("x", "y")]))
        sent = []
        rc, out = self.main(1, {"DISCORD_WEBHOOK_URL": "https://hook"},
                            lambda req, timeout: sent.append(req) or mock.MagicMock())
        self.assertEqual((rc, len(sent)), (0, 1))
        self.assertEqual(sent[0].get_header("User-agent"), N.USER_AGENT)
        self.assertIn("posted 2 alert(s)", out)          # the failure and the daily summary
        self.assertEqual(self.memory_now()["status"], "fail")

    def test_nothing_new(self):
        self.write(self.report, report())
        self.write(self.memory, {"status": "pass", "warnings": [], "summary_date": N.datetime.now(N.timezone.utc).strftime("%Y-%m-%d")})
        rc, out = self.main(0, {"DISCORD_WEBHOOK_URL": "https://hook"})
        self.assertIn("nothing new to post", out)

    def test_a_failed_delivery_does_not_fail_the_run_or_update_memory(self):
        self.write(self.report, report(failed=[("x", "y")]))
        self.write(self.memory, {"status": "pass", "warnings": []})
        def down(req, timeout):
            raise urllib.error.URLError("unreachable")
        rc, out = self.main(1, {"DISCORD_WEBHOOK_URL": "https://hook"}, down)
        self.assertEqual(rc, 0)
        self.assertIn("Discord notification failed", out)
        self.assertEqual(self.memory_now()["status"], "pass")

    def test_unreadable_report_or_memory(self):
        self.write(self.report, "{not json")
        self.write(self.memory, "also not json")
        rc, _ = self.main(2)
        self.assertEqual((rc, self.memory_now()["status"]), (0, "error"))
        self.assertIsNone(N.load_json(None))

    def test_runs_as_a_script(self):
        import runpy
        self.write(self.report, report())
        argv = ["notify_discord.py", "--report", self.report, "--exit-code", "0", "--memory", self.memory]
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(sys, "stdout", io.StringIO()):
            with self.assertRaises(SystemExit) as done:
                runpy.run_path(N.__file__, run_name="__main__")
        self.assertEqual(done.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
