# Audit log

*Current source.* Stainless keeps a local record of update decisions and of changes to
managed profiles. It is the first part of
the audit foundation in [#10](https://github.com/stainless-browser/stainless/issues/10). Browsing is
not recorded.

Choose **Activity History...** in the S menu to read it, newest first. The file is
`~/Library/Application Support/Stainless Updater/audit.jsonl`, readable only by your macOS account.
It never leaves the Mac.

## What is recorded

| Operation | Recorded |
| --- | --- |
| Update check, recovery check at start | Only when the result differs from the last one of that kind, so an unchanged check every four hours adds nothing |
| Install, update from a file, GitHub token saved or removed, mirrors changed | Every time, whether it worked or failed |
| [Managed profile](profile-isolation.md) created, backed up or restored | Every confirmed request, whether it worked or failed |
| Opening a profile, Guest or Incognito | Never, because it would show when you browse |
| Reading the status, mirrors, profiles or history | Never |

Each event has a time, the operation, its result and the message that the updater showed. A refused
update says why, for example a wrong signature. Before an event is written, Stainless hides GitHub
tokens, bearer tokens, and names, passwords and queries in web addresses, and shortens your home
folder to `~`. Mirror addresses stay visible. Profiles and backups appear under their random IDs, not
the names you gave them.

If the log cannot be written, the operation continues and the problem is reported on its error output.
The updater and the profile helper take turns through `audit.lock`.

## Format

One JSON object per line, described by the [`audit-event-v1`](schemas/audit-event-v1.schema.json)
schema:

```json
{"schema_version":1,"sequence":1,"time":1798120001,"source":"updater","action":"check","outcome":"completed","result":"staged","detail":"0.1.0-preview.99: Update verified and staged. Restart Stainless when ready.","previous":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0c1498bc964e6a65dac8db306ad61f3303d434e5e0fb6554e609d14751c9b8c1"}
```

`hash` is the SHA-256 of the text `stainless-audit-event-v1`, a line feed, and the same JSON with an
empty `hash`. `previous` is the hash of the line before, or 64 zeros for the first event. Key order
and spacing are fixed, so any edit to a line changes its hash.

## What the check proves

Opening the history checks the whole file. It detects an edited, deleted, inserted or reordered
event, and a last line cut short by a crash.

It does **not** detect:

- **Whole events removed from the end.** Nothing after them refers to them.
- **A rewritten log.** The chain has no secret, so a program running as you can build a new, valid
  one. Signed checkpoints are later work in #10.
- **A wrong clock.** Times come from the Mac.

A damaged log is not repaired or deleted. The next recorded operation renames it to
`audit-damaged-TIME-N.jsonl` and starts a new log, whose first event says why.

## Size

When the file passes 1 MiB, Stainless deletes the older half and adds an event saying which numbers
are gone. A log that starts later than event 1 without that notice fails the check.

To erase the history, delete the file. The next recorded operation starts a new one.

## Not included yet

Encryption, per-profile logs, signed checkpoints, evidence files, export, and events from the
browser, agents or privacy controls. The log is not encrypted because it holds no browsing data.
Events that do will need the encrypted store in #10.
