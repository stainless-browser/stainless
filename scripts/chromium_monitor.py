#!/usr/bin/env python3
"""Keeps one GitHub tracking issue in step with `./tools/stainless security-status --report`.

The daily monitor workflow runs it. A pin that is behind, ahead of or inconsistent with
official Mac Stable opens the issue or updates it when upstream moves again; a current pin
closes it. Exit 2 means the report is invalid, exit 1 that GitHub refused a request.
"""

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

LABEL = "chromium-monitor"
AREA_LABEL = "area:release"
MARKER = re.compile(r"<!-- chromium-monitor: (\w+) ([0-9.]+) -->")
VERSION = re.compile(r"[0-9]+(\.[0-9]+){3}")
REVISION = re.compile(r"[0-9a-f]{40}")
STATES = ("current", "superseded", "ahead", "inconsistent")
MAX_REPORT_BYTES = 64 * 1024
RELEASE_NOTES = "https://chromereleases.googleblog.com/search/label/Stable%20updates"
RUNBOOK = ".github/skills/chromium-update/SKILL.md"
CRITICAL_HOURS = 24
SECURITY_HOURS = 72


class MonitorError(Exception):
    """Invalid report."""


def read_report(path):
    path = Path(path)
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise MonitorError("The status report is too large")
    try:
        report = json.loads(path.read_text())
    except ValueError as error:
        raise MonitorError(f"The status report is not JSON: {error}") from error
    try:
        valid = (
            report["schema_version"] == 1
            and report["state"] in STATES
            and isinstance(report["checked_at"], int)
            and report["checked_at"] > 0
            and all(
                VERSION.fullmatch(report[side]["version"])
                and REVISION.fullmatch(report[side]["revision"])
                for side in ("pinned", "official")
            )
            and all(report[key].startswith("https://") for key in ("metadata_url", "source_url"))
        )
    except (KeyError, TypeError, AttributeError) as error:
        raise MonitorError(f"The status report is incomplete: {error!r}") from error
    if not valid:
        raise MonitorError("The status report has unexpected values")
    return report


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def stamp(moment):
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def title(report):
    pinned, official = report["pinned"]["version"], report["official"]["version"]
    return {
        "superseded": f"Rebase onto Chromium {official} (pinned {pinned})",
        "ahead": f"Pinned Chromium {pinned} is newer than Mac Stable {official}",
        "inconsistent": f"Chromium {official} revision differs from the pin",
    }[report["state"]]


def body(report, run_url):
    pinned, official = report["pinned"], report["official"]
    checked = utc(report["checked_at"])
    lines = [
        f"<!-- chromium-monitor: {report['state']} {official['version']} -->",
        "The daily Chromium monitor found that the source pin is not the verified official "
        "Mac Stable release.",
        "",
        "| | Version | Revision |",
        "| --- | --- | --- |",
        f"| Pinned in `chromium/manifest.json` | {pinned['version']} | `{pinned['revision']}` |",
        f"| Official Mac Stable | {official['version']} | `{official['revision']}` |",
        "",
        f"Detected {stamp(checked)}. Evidence: [release metadata]({report['metadata_url']}), "
        f"[source `chrome/VERSION`]({report['source_url']}).",
        "",
    ]
    if report["state"] == "superseded":
        lines += [
            "Response targets from #6, counted from detection:",
            "",
            f"- Critical security release: published preview by "
            f"{stamp(checked + timedelta(hours=CRITICAL_HOURS))}.",
            f"- Other security update: published preview by "
            f"{stamp(checked + timedelta(hours=SECURITY_HOURS))}.",
            "",
            f"The monitor cannot tell the severity. Read the [Chrome Releases stable "
            f"updates]({RELEASE_NOTES}) post for {official['version']} and note the severity "
            f"here, then follow the [Chromium update runbook]({RUNBOOK}).",
        ]
    else:
        lines += [
            "This is a provenance discrepancy, not an update. Do not downgrade the pin. Stop "
            f"build, package and release work until it is explained; see the [Chromium update "
            f"runbook]({RUNBOOK}).",
        ]
    lines += [
        "",
        "The monitor updates this issue when upstream moves again and closes it once the pin "
        "on `main` matches. A matching pin is not a published preview: installed browsers "
        "get the fix only with the next release.",
    ]
    if run_url:
        lines += ["", f"[Monitor run]({run_url})"]
    return "\n".join(lines) + "\n"


class GitHub:
    def __init__(self, repository, executable="gh"):
        self.repository = repository
        self.executable = executable

    def run(self, *args):
        result = subprocess.run(
            [self.executable, *args, "--repo", self.repository],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout

    def open_issues(self):
        listed = self.run(
            "issue", "list", "--state", "open", "--label", LABEL,
            "--limit", "50", "--json", "number,body",
        )  # fmt: skip
        return sorted(json.loads(listed), key=lambda issue: issue["number"])


def sync(report, github, run_url=None):
    """Returns a one-line description of what changed."""
    github.run(
        "label", "create", LABEL, "--force", "--color", "b60205",
        "--description", "Opened by the daily Chromium monitor",
    )  # fmt: skip
    issues = github.open_issues()
    official = report["official"]["version"]
    if report["state"] == "current":
        for issue in issues:
            github.run(
                "issue", "close", str(issue["number"]), "--comment",
                f"The pin on `main` now matches official Mac Stable {official} "
                f"(checked {stamp(utc(report['checked_at']))}). Installed browsers get it "
                "with the next published preview.",
            )  # fmt: skip
        return f"Pin is current ({official}); closed {len(issues)} tracking issue(s)"
    wanted_title, wanted_body = title(report), body(report, run_url)
    if not issues:
        url = github.run(
            "issue", "create", "--title", wanted_title, "--body", wanted_body,
            "--label", LABEL, "--label", AREA_LABEL,
        ).strip()  # fmt: skip
        return f"Opened {url}: {wanted_title}"
    issue = issues[0]
    marker = MARKER.search(issue.get("body") or "")
    if marker and marker.groups() == (report["state"], official):
        return f"Issue #{issue['number']} already tracks {report['state']} {official}"
    github.run(
        "issue", "edit", str(issue["number"]), "--title", wanted_title, "--body", wanted_body
    )
    github.run(
        "issue", "comment", str(issue["number"]), "--body",
        f"Upstream changed since this issue was last updated. Now: {wanted_title}. "
        "The response targets above restart from this detection.",
    )  # fmt: skip
    return f"Updated issue #{issue['number']}: {wanted_title}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report", required=True, help="security-status --report output")
    parser.add_argument("--repository", required=True, help="OWNER/NAME")
    parser.add_argument("--run-url", help="link to the monitor run")
    arguments = parser.parse_args(argv)
    try:
        report = read_report(arguments.report)
        print(sync(report, GitHub(arguments.repository), arguments.run_url))
    except (MonitorError, OSError) as error:
        print(f"chromium-monitor: {error}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        print(
            f"chromium-monitor: gh {' '.join(error.cmd[1:3])} failed "
            f"({error.returncode}): {error.stderr.strip()}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
