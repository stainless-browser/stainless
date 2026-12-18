"""Checks scripts/chromium_monitor.py against a synthetic GitHub CLI.

The fake gh keeps issues in a JSON file in a temporary directory. No network, credentials
or real issues are involved.
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import chromium_monitor as monitor  # noqa: E402

REPOSITORY = "example/stainless"
FAKE_GH = r"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

state_path = Path(os.environ["FAKE_GH_STATE"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]
assert args[-2:] == ["--repo", "example/stainless"], args
args = args[:-2]


def options(name):
    return [args[i + 1] for i, value in enumerate(args) if value == name]


state["calls"].append(args[:2])
if state.get("fail") == args[:2]:
    print("synthetic refusal", file=sys.stderr)
    sys.exit(1)
if args[:2] == ["label", "create"]:
    state["labels"].append(args[2])
elif args[:2] == ["issue", "list"]:
    label = options("--label")[0]
    print(json.dumps([
        {"number": issue["number"], "body": issue["body"]}
        for issue in state["issues"] if issue["open"] and label in issue["labels"]
    ]))
elif args[:2] == ["issue", "create"]:
    number = len(state["issues"]) + 1
    state["issues"].append({
        "number": number, "open": True, "title": options("--title")[0],
        "body": options("--body")[0], "labels": options("--label"), "comments": [],
    })
    print(f"https://github.invalid/example/stainless/issues/{number}")
else:
    issue = next(issue for issue in state["issues"] if issue["number"] == int(args[2]))
    if args[:2] == ["issue", "edit"]:
        issue["title"], issue["body"] = options("--title")[0], options("--body")[0]
    elif args[:2] == ["issue", "comment"]:
        issue["comments"].append(options("--body")[0])
    elif args[:2] == ["issue", "close"]:
        issue["open"] = False
        issue["comments"].append(options("--comment")[0])
    else:
        sys.exit(f"unexpected gh call: {args}")
state_path.write_text(json.dumps(state))
"""


def report(state="superseded", pinned="158.0.8127.18", official="158.0.8127.37", **changes):
    value = {
        "schema_version": 1,
        "checked_at": 1_800_000_000,
        "state": state,
        "pinned": {"version": pinned, "revision": "a" * 40},
        "official": {"version": official, "revision": "b" * 40},
        "metadata_url": "https://metadata.invalid/releases",
        "source_url": "https://source.invalid/VERSION",
    }
    value.update(changes)
    return value


class MonitorTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.state = self.directory / "state.json"
        self.state.write_text(json.dumps({"calls": [], "labels": [], "issues": []}))
        self.gh = self.directory / "gh"
        self.gh.write_text(FAKE_GH)
        self.gh.chmod(self.gh.stat().st_mode | stat.S_IXUSR)
        os.environ["FAKE_GH_STATE"] = str(self.state)
        self.addCleanup(os.environ.pop, "FAKE_GH_STATE")
        self.github = monitor.GitHub(REPOSITORY, str(self.gh))

    def issues(self):
        return json.loads(self.state.read_text())["issues"]

    def calls(self):
        return json.loads(self.state.read_text())["calls"]

    def test_superseded_pin_opens_one_issue_with_both_response_targets(self):
        message = monitor.sync(report(), self.github, "https://runs.invalid/1")
        (issue,) = self.issues()
        self.assertIn("Opened https://github.invalid/example/stainless/issues/1", message)
        self.assertEqual(issue["title"], "Rebase onto Chromium 158.0.8127.37 (pinned 158.0.8127.18)")
        self.assertEqual(issue["labels"], ["chromium-monitor", "area:release"])
        for text in (
            "<!-- chromium-monitor: superseded 158.0.8127.37 -->",
            "Detected 2027-01-15 08:00 UTC",
            "by 2027-01-16 08:00 UTC",
            "by 2027-01-18 08:00 UTC",
            "`" + "a" * 40 + "`",
            "`" + "b" * 40 + "`",
            "https://runs.invalid/1",
        ):
            self.assertIn(text, issue["body"])
        self.assertNotIn("\u2014", issue["title"] + issue["body"])

        again = monitor.sync(report(checked_at=1_800_086_400), self.github)
        self.assertIn("already tracks superseded 158.0.8127.37", again)
        (unchanged,) = self.issues()
        self.assertEqual(unchanged, issue)

    def test_a_newer_upstream_release_updates_the_same_issue(self):
        monitor.sync(report(), self.github)
        message = monitor.sync(report(official="158.0.8127.60"), self.github)
        (issue,) = self.issues()
        self.assertIn("Updated issue #1", message)
        self.assertEqual(issue["title"], "Rebase onto Chromium 158.0.8127.60 (pinned 158.0.8127.18)")
        self.assertIn("superseded 158.0.8127.60", issue["body"])
        self.assertEqual(len(issue["comments"]), 1)
        self.assertIn("restart from this detection", issue["comments"][0])

    def test_a_current_pin_closes_the_issue_and_opens_nothing(self):
        current = report("current", pinned="158.0.8127.37")
        self.assertIn("closed 0", monitor.sync(current, self.github))
        self.assertEqual(self.issues(), [])
        monitor.sync(report(), self.github)
        self.assertIn("closed 1", monitor.sync(current, self.github))
        (issue,) = self.issues()
        self.assertFalse(issue["open"])
        self.assertIn("next published preview", issue["comments"][0])

    def test_provenance_discrepancies_warn_against_downgrading(self):
        for state, pinned, expected in (
            ("ahead", "159.0.9000.1", "Pinned Chromium 159.0.9000.1 is newer than Mac Stable"),
            ("inconsistent", "158.0.8127.37", "revision differs from the pin"),
        ):
            with self.subTest(state):
                self.state.write_text(json.dumps({"calls": [], "labels": [], "issues": []}))
                monitor.sync(report(state, pinned=pinned), self.github)
                (issue,) = self.issues()
                self.assertIn(expected, issue["title"])
                self.assertIn("Do not downgrade the pin", issue["body"])
                self.assertNotIn("Response targets", issue["body"])

    def test_invalid_reports_change_nothing(self):
        path = self.directory / "report.json"
        arguments = ["--report", str(path), "--repository", REPOSITORY]
        for value in (
            report(schema_version=2),
            report("stale"),
            report(official="158.0.8127"),
            report(checked_at="now"),
            report(source_url="http://source.invalid/VERSION"),
            {"schema_version": 1},
            report(pinned={"version": "158.0.8127.18", "revision": "A" * 40}),
        ):
            path.write_text(json.dumps(value))
            self.assertEqual(monitor.main(arguments), 2, value)
        path.write_text("{")
        self.assertEqual(monitor.main(arguments), 2)
        path.write_text(" " * (monitor.MAX_REPORT_BYTES + 1))
        self.assertEqual(monitor.main(arguments), 2)
        self.assertEqual(monitor.main(["--report", str(path / "missing"), "--repository", REPOSITORY]), 2)
        self.assertEqual(self.calls(), [])

    def test_a_refused_request_fails_the_run(self):
        path = self.directory / "report.json"
        path.write_text(json.dumps(report()))
        state = json.loads(self.state.read_text())
        state["fail"] = ["issue", "create"]
        self.state.write_text(json.dumps(state))
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/chromium_monitor.py"),
             "--report", str(path), "--repository", REPOSITORY],
            env={**os.environ, "PATH": f"{self.directory}{os.pathsep}{os.environ['PATH']}"},
            capture_output=True,
            text=True,
        )  # fmt: skip
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("gh issue create failed (1): synthetic refusal", result.stderr)
        self.assertEqual(self.issues(), [])


if __name__ == "__main__":
    unittest.main()
