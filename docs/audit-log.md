# Audit log

*From preview.17.* Stainless keeps an encrypted local record of update decisions, of changes to
managed profiles and of changed privacy settings, and can export it as a signed bundle. This is the audit foundation of
[#10](https://github.com/stainless-browser/stainless/issues/10). Browsing is not recorded.

Everything is under **Activity** in the S menu, whose first line says what is recorded:

| Menu item | What it does |
| --- | --- |
| **History and Settings...** | Checks the log, lists it newest first, and sets what to record and for how long |
| **Attach File...** | Stores a HAR file, trace, log, page, screenshot or other file as evidence, without its secrets |
| **Export Bundle...** | Writes the whole history and its evidence to one signed file, encrypted if you add recipients |
| **Open Bundle...** | Checks someone's bundle and lists its events. Nothing in it is unpacked or run |
| **Copy My Recipient Key** | Copies the key that others need to encrypt a bundle for you. It is not a secret |
| **Send to OpenTelemetry...** | Sends the events once to an address you enter |
| **Erase History...** | Deletes all events and evidence. The new log starts by saying so |

## What is recorded

| Operation | Recorded |
| --- | --- |
| Update check, recovery check at start | Only when the result differs from the last one of that kind |
| Install, update from a file, GitHub token saved or removed, mirrors changed | Every time, whether it worked or failed |
| [Managed profile](profile-isolation.md) created, backed up or restored | Every confirmed request, whether it worked or failed |
| Attaching, exporting, sending, erasing, changed settings | Every time. An attachment that is refused is not recorded |
| [Privacy setting](#privacy-settings) changed | Every time |
| Visited sites, blocked requests, warnings about a site | Never |
| Opening a profile, Guest, Relay or Incognito | Never, because it would show when you browse |
| Reading the status, mirrors, profiles, history or a bundle | Never |

Profiles and backups appear under their random IDs, not the names you gave them. If the log cannot be
written, the operation continues and the problem is reported on its error output.

### Privacy settings

| Setting | What the event says |
| --- | --- |
| [Ad and tracker blocking](ad-tracker-blocking.md) | On or off for all sites |
| Blocking exception for a site | That one was added or removed, **not which site** |
| Your own rules | How many rules apply now, not the rules |
| [Firewall](firewall.md) rules | How many rules apply now, not the rules |
| Regional lists | The list's language, and on or off |
| [Warnings about dangerous sites](threat-protection.md) | On or off |
| [Asking before keeping programs](risky-downloads.md) | On or off |
| Warnings before unencrypted sites | Off, balanced or strict |
| Secure DNS | Off, automatic or secure, not the provider |
| [Proxy](proxy-dns.md) | This Mac's, none or your own, not its address |
| [VPN](vpn.md) | On, off or removed, not its server |
| Certificates from Keychain Access | Trusted or not |
| Certificates added in Stainless | That the list changed, not their names |
| [Vault](vault.md) | That it was created or deleted, that its recovery key, passphrase or Touch ID key changed, or that items were imported or exported. Never which item was used |

The browser hands these to the log through a command that accepts only a fixed set of values and
numbers, so a site cannot get in by mistake. Only the installed app's own profile is covered: Guest and
Incognito must leave no trace, and managed profiles have no log of their own yet. A setting changed
through a file or an extension is recorded like one changed in Settings.

**Levels.** Decisions and actions are recorded at every level.

| Level | Also records |
| --- | --- |
| Decisions, actions and errors | Observations that failed |
| Everything except video (default) | All observations, such as a loaded page |
| Everything, with video | All observations, and accepts video files |

Today's events are all decisions and actions, so the level only decides whether you can attach a video.
Observations will come from agents and developer tools. Events caused by a person browsing are refused
at every level unless `record_human` is set in `settings.json`; nothing in Stainless creates them.

**Retention.** Events are kept for 365 days unless you choose another period. The oldest events also go
when the log passes 2 MiB or the evidence 256 MiB. Evidence goes with the last event that names it, and
a new event says which numbers are gone. Old events are deleted the next time something is recorded, up
to a day late.

## Storage

The folder is `~/Library/Application Support/Stainless Updater/audit`, readable only by your macOS
account.

| File | Content |
| --- | --- |
| `events.log` | One encrypted event per line, after its number |
| `checkpoint.json` | The number and hash of the newest event, signed after every write |
| `evidence/` | Encrypted files. Equal content is stored once, under a name that does not reveal its hash |
| `settings.json`, `detection.json` | Level and retention, and your own [detection rules](#hidden-data) |

One random secret in the login Keychain, `Stainless Audit Log` / `app`, gives every key: AES-256-GCM for
storage, Ed25519 for signatures and X25519 for receiving bundles. Each log has a scope, so profiles and
workspaces can get their own folder and secret; only the scope `app` exists today.

Apple's `security` tool holds the Keychain item, because each unsigned build of Stainless has a new
identity and macOS would ask for permission after every update. The consequence: **any program running
as you can read the secret** and with it the log. The encryption protects copies of the folder, such as
backups and synced or stolen files, not a compromised account.

Without the secret the log cannot be read. Stainless then sets it aside and starts a new one.

## Hidden data

Text is searched before it is stored, and again with the current rules before it is exported or sent.
What is found is replaced by a placeholder such as `[hidden:github-token:1]`. Within one file equal
values get equal numbers, so a request can still be matched to the response that returned its token.
Results name the kind of data and how often it occurred, never the value.

- **Patterns:** private keys, tokens of GitHub, AWS, Google, Slack and AI services, web tokens, HTTP
  logins, values named as passwords or tokens, payment card numbers, email addresses.
- **Web addresses:** names, passwords, queries and fragments.
- **JSON:** fields whose name says that they are secret, cookies, and HTTP headers not known to be safe.
- **HAR files:** also the content of every request, response and WebSocket message.
- **Traces:** also embedded pictures.

Pattern matching misses secrets that look like ordinary text. **Read an export before you share it.**
Pictures, video and other binary files cannot be searched. They are stored encrypted, marked as not
inspected, and left out of exports unless you include them.

`detection.json` adds your own patterns and turns rules off for one source: `evidence` for files
and everything in a bundle, `otlp` for sending, or an event's source, such as `updater`, for recording
it. With this file HAR files keep their readable bodies, still without
passwords and tokens:

```text
{
  "rules": [{"id": "badge", "reason": "badge number", "pattern": "BADGE-([0-9]+)"}],
  "exceptions": [{"rule": "http-body", "source": "evidence", "because": "needed to replay"}]
}
```

Only the first group of a pattern is hidden, or the whole match if it has none. While the file has a
mistake, nothing is recorded, exported or sent.

## Event format

Events follow the [`audit-event-v1`](schemas/audit-event-v1.schema.json) schema:

```json
{"schema_version":1,"sequence":1,"time":1798120001,"actor":"app","kind":"decision","source":"updater","action":"check","outcome":"completed","result":"staged","detail":"0.1.0-preview.99: Update verified and staged. Restart Stainless when ready.","previous":"0000000000000000000000000000000000000000000000000000000000000000","hash":"c44d5b12e5bdbbdc5c3924b8289d9a66950f0c450fefcfb1364c56c86dbe3762"}
```

`hash` is the SHA-256 of the text `stainless-audit-event-v1`, a line feed, and the same JSON with an
empty `hash`. `previous` is the hash of the event before, or 64 zeros for the first. Key order and
spacing are fixed, so any edit changes the hash.

## Bundles

A bundle is a ZIP file with `manifest.json` ([`audit-bundle-v1`](schemas/audit-bundle-v1.schema.json)),
`signature.json`, `events.jsonl` and `evidence/`. The manifest lists the Stainless, Chromium and macOS
versions, the last checkpoint, what this export hid, and for each piece of evidence whether it is
included, not inspected, missing or changed. `complete` is true only if every event since the first and
all evidence are there. The same history gives the same bytes.

With recipients the ZIP file is encrypted with AES-256-GCM, and its key with HPKE (RFC 9180, X25519,
HKDF-SHA-256, AES-256-GCM) for each of them. Add your own key if you want to open it too. The file shows
how many recipients there are, not who.

Opening a bundle checks the signature, the manifest, every hash, the event chain and the checkpoint,
and refuses files that the manifest does not list. The signature proves that nothing changed since the
export. It does **not** prove who made the bundle: compare the key that is shown with the sender.

## OpenTelemetry

**Send to OpenTelemetry...** posts all events as OTLP/HTTP JSON logs, for example to
`https://collector.example.com/v1/logs`. It needs HTTPS, except to this Mac, follows no redirects and
sends no login. Evidence is never sent. Nothing is sent later on its own, and sending
again sends the same events again.

## What the check proves

Reading the log finds an edited, deleted, inserted or reordered event, including events removed from the
end, and an incomplete last line. It does **not** detect:

- **An older copy of the whole folder.** It was valid once. An exported bundle shows how far the log
  had reached.
- **A log rewritten by a program running as you**, which can read the secret.
- **A wrong clock.** Times come from the Mac.

A damaged log is not repaired or deleted. The next recorded operation moves it with its evidence to
`damaged-TIME-N` and starts a new log, whose first event says why.

## Not included yet

These parts of #10 wait for features that do not exist yet:

- Events from agents and developer tools, and automatic capture of screenshots, pages,
  network traffic, state changes and video, with masking of regions.
- Logs for profiles and workspaces, and the steps, mocks and permissions to replay a recording. The
  placeholders are ready for values from the credential vault (#11).
