# Verifying automatic updates on macOS

This is the installed-browser acceptance procedure for [#6](https://github.com/stainless-browser/stainless/issues/6)
and [#37](https://github.com/stainless-browser/stainless/issues/37), not a claim that those gates pass.
Record results in [epic #1](https://github.com/stainless-browser/stainless/issues/1) and track the
run in [#46](https://github.com/stainless-browser/stainless/issues/46). Keep every unexecuted,
failed or unsupported gate open.

## Current eligible pair

Both releases are public, so downloading them needs no GitHub sign-in or token:

| Role | Release | Chromium | Download |
| --- | --- | --- | --- |
| N | [0.1.0-preview.12](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.12), build 12 | 160.0.8195.19 | `Stainless-0.1.0-preview.12-macos-arm64.dmg` |
| N+1 | [0.1.0-preview.13](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.13), build 13 | 160.0.8195.19 | Updater ZIP, discovered automatically |

Preview.12 is the earliest N whose helper does not roll a good update back; see the
[2026-12-11 run](#recorded-run-2026-12-11-preview9-to-preview11). **This pair passed** the
automatic update in the [2026-12-13 run](#recorded-run-2026-12-13-preview12-to-preview13).
Managed roots still need a run with registered synthetic roots.

## Provision the two environments

| Environment | Required boundary |
| --- | --- |
| Publisher | Only needed for a new N+1: the existing build host, exact committed source, release-write access through `gh`, current official Mac Stable evidence and dependency audit |
| Installed client | Separate supported Apple Silicon Mac or a genuinely separate logged-in macOS user, its own home/profile/Keychain, no checkout or developer dependencies, and a user-writable `~/Applications` installation |

A temporary directory, sanitized `PATH`, changed `HOME`, headless browser, Linux VM or another
profile belonging to the build user is not a separate clean macOS environment. Do not create
accounts, switch the user's desktop, alter their installed browser/profile or reuse unrelated
VMs without authorization. If no suitable environment is provisioned, finish source work and
record the installed-client gates as blocked.

Preview.9 and later check anonymously: the client needs no token or GitHub account. Do not
add one for this procedure. Publisher `gh` access is not client authorization.

## Prepare a newer version pair

Only needed when the current pair is no longer eligible or a later N+1 is required.
Releases go through [`scripts/release.sh`](releasing.md) on the build host, which runs the
[Chromium maintenance](build-macos.md#maintaining-chromium) gate, bumps a fresh monotonically
increasing version/build, keeps `profile_schema: 1` and publishes through release CI.
`security-status` must verify both the version/revision and the official source `chrome/VERSION`.
Unavailable or inconsistent upstream evidence blocks a new candidate. If the pin is newer
than fresh official Mac Stable metadata, stop and resolve it; never downgrade or reuse an
older successful check. Never overwrite N or republish different bytes under its version.

N and N+1 must both be actual published releases with matching DMG, ZIP, feed, checksums,
source revision and build manifest. Install N before making N+1 available if possible.
An older N is a short-lived synthetic update fixture, not a recommendation to browse with a
superseded engine. Keep its browsing limited to synthetic/local content.

## Exercise the installed updater

1. In the clean test account, download N's actual DMG and `SHA256SUMS` from its
   release page. Verify the DMG with `shasum -a 256`, mount it, copy `Stainless.app` into
   `~/Applications`, and eject it. Follow the [unsigned-app guidance](install-macos.md)
   without disabling Gatekeeper globally.
2. Launch that installed app normally, without `--headless`, `--user-data-dir` or developer
   flags. Those modes intentionally do not start the production updater or emit its
   startup-health signal. Confirm the installed version/build and default Stainless profile.
3. Use only synthetic state: create a bookmark named `Stainless update fixture` targeting
   `about:blank#stainless-bookmark`, open two distinct synthetic tabs, and select
   **Settings > On startup > Continue where you left off**. Quit/relaunch N once and
   confirm this state before testing the update.
4. Evidence startup discovery: with N+1 already published, quit N and its updater, then
   relaunch N normally. It should discover, download, verify and stage N+1 without a click.
   Never press **Check for Updates** for this; record any manual check separately. Observe a
   four-hour periodic check separately if claiming the periodic gate.
5. Record the staged target and visible status. Do not replace the app manually or point
   the client at a local payload directory. The production client must obtain the actual
   published feed and ZIP over validated HTTPS and verify the complete payload.
6. Choose **Restart to Update**. Resolve any browser quit prompt normally; never force-close
   user work. Confirm N+1 launches from the installed path, retains the exact bookmark and
   both tabs, and can navigate normally. Allow its real 30-second startup-health signal;
   never write a marker or inject `--observed-start` to manufacture this evidence.
7. Confirm the updater reports a healthy transaction, the installed bundle passes
   `codesign --verify --deep --strict`, and the previous app/profile snapshot is retained.
   Ad-hoc integrity verification is not publisher signing or proof of native sandboxing.
   Record actual installed sandbox/site-isolation evidence separately or keep that gate open.
8. macOS may ask for the login Keychain password for **Stainless Safe Storage** when N+1
   first starts, because every unsigned build has a new ad-hoc identity. Record what you
   chose. Without approval, encrypted cookies and saved passwords are not verified.

Record the actual actions and observations, not just file existence or an updater exit code.
A healthy startup marker establishes responsive startup, not bookmark/session correctness
or the complete native browsing matrix. Screenshots, when needed, must show only the
synthetic test environment.

Managed-root coverage is an additional installed-client gate. Use only an authorized setup
with already explicitly registered synthetic roots; record its provisioning separately without
silently importing a real profile or adding developer dependencies to the clean client.
Confirm that the helper preparing the update uses journal format 2, then record each root's
synthetic bookmarks/session, registry compatibility floor, snapshot and failed-state retention.
Exercise interruption/retry across root, registry and app restoration. Older helpers provide
no historical managed snapshots; a new payload alone cannot satisfy this gate. If that
fixture/setup or the actual version pair is unavailable, leave multi-root installed evidence open.

## Failure and recovery evidence

| Risk | Existing isolated coverage | Additional installed-client evidence |
| --- | --- | --- |
| Offline, HTTP 401/403 | Production HTTPS client through loopback fixtures; failures are errors, not "current" | Browser remains usable offline or without access; correct visible error and retry after restoring access |
| TLS failure, unsafe/excessive redirects, credential forwarding | Synthetic private CA; untrusted certificates rejected; cross-origin CDN requests must contain no authorization | Actual GitHub release download without certificate overrides or publisher-token reuse |
| Malformed/oversized metadata, stale build, wrong target/schema | Production discovery and shared validation fixtures | Any operator-run negative case must leave the installed app and synthetic state unchanged |
| Truncated/oversized download, wrong hash | Production streamed download and hash/staging rejection; synthetic app/profile sentinels preserved | Interrupted real download/retry without a partial installation |
| Live browser lock, denied app-folder permission, interrupted exchange | Native filesystem transaction fixtures | Visible installation failure/retry and usable retained installation in the clean account |
| Failed launch/profile recovery | Native app/profile exchange and real release-payload tests, with injected startup signals | Actual failed-launch recovery with matching prior app/profile and preserved synthetic bookmarks/session |
| Registered-root recovery and compatibility floors | Synthetic multi-root swaps, registry restoration, partial-permission failure/retry, corrupt/future snapshot rejection and missing legacy coverage | Actual journal-2 automatic update and interrupted recovery preserving every synthetic registered root; no successful rollback after partial restoration |

Do not publish intentionally corrupt previews to an active feed, change production trust
sources, disable TLS/sandboxing or add a health-signal bypass to obtain a negative result.
Unsafe or unavailable native failure exercises remain open. Local fixtures are useful
regressions, not evidence that the actual clean installed browser recovered.

Retain previous apps, profile snapshots, failed state and transaction journals until the
replacement and required recovery checks are healthy. Test removal only in the isolated
account, following the [removal guide](install-macos.md#remove-stainless). Forget update
authorization there before removing its app; never delete the build user's data or packages.

## Recorded run: 2026-12-13, preview.12 to preview.13

Evidence for [#46](https://github.com/stainless-browser/stainless/issues/46): the first
published pair whose automatic update passed.

**Environment.** A fresh `ghcr.io/cirruslabs/macos-tahoe-vanilla` Tart VM on the build Mac
(arm64), with its own macOS installation, admin user, home and Keychain, and no checkout,
Xcode, Rust or Homebrew. It is a separate clean macOS host, not a separate physical Mac. All
browsing state was synthetic. The app was installed in `/Applications`, which the admin user
can write.

**Artifacts.** Both previews are Chromium 160.0.8195.19
(`5a8465c2f0d8a642643ed08b19b7070c354b5cad`). N is preview.12 (source `d766c89`): DMG
233,274,132 bytes, SHA-256 `670a2a7022278f5c82777e915dcb37a00c002658c69e4da35924872c94a68b6c`.
N+1 is preview.13 (source `5e55de0`): updater ZIP 210,775,168 bytes, SHA-256
`a26a4b96cee11a4b7b6ba90d15f13974d0410607b32877bd4918324b537e327a`.

| Check | Result | Observed |
| --- | --- | --- |
| Download DMG and `SHA256SUMS`, no sign-in | Pass | Downloaded with `curl` over SSH because the VM has no clipboard agent; `shasum -c` OK. Not quarantined, so Gatekeeper and **Open Anyway** were not exercised |
| Bookmark, two tabs and **Continue where you left off** across an N restart | Pass | State restored |
| Startup discovery, download, verification, staging | Pass | No click and no token; `ready.json` names build 13 with the published ZIP's size and hash |
| First automatic installation after quitting N | Fail, retried | "Chromium singleton ownership is present"; nothing replaced, the staged update kept. A moment later no browser ran and no `SingletonLock` remained: the updater had installed as the browser was still removing its lock |
| **Restart to Update**, N to N+1 | Pass | Installed, launched with `--restore-last-session`, `awaiting_health` with `observed_launch` false, then `healthy: 0.1.0-preview.13` |
| State after update | Pass | `StainlessVersion` 0.1.0-preview.13, build 13, `codesign --verify --deep --strict` OK, bookmark and both tabs kept, a normal page loads, the browser keeps running, no crash report |
| Retained recovery data | Pass | Transaction phase `healthy`; app/profile backup and `profiles.json` retained under the transaction ID |
| **Stainless Safe Storage** Keychain prompt | Allowed | Asked once on the new ad-hoc identity; **Always Allow** chosen |

The install failure is fixed in current source: the snapshot now waits up to 10 seconds for an
exiting browser's `SingletonLock` to go before refusing. Installed preview.12 and preview.13
keep the old behavior, so a retry by **Restart to Update** may be needed once.

**Not covered.** Gatekeeper and **Open Anyway**, offline and denied-permission behavior (see
the 2026-12-11 run), an installed failed-launch rollback, interrupted download, the four-hour
periodic check, managed roots, saved-password and cookie checks after the update, Incognito
isolation and a separate physical Mac.

## Recorded run: 2026-12-11, preview.9 to preview.11

Partial evidence for [#46](https://github.com/stainless-browser/stainless/issues/46). It
closes no gate: the published pair failed its automatic update.

**Environment.** A macOS 26.6.2 (25G83) guest VM (`VirtualMac2,1`, arm64) on the build Mac,
with its own macOS installation, user, home and Keychain, System Integrity Protection and
Gatekeeper on, and no checkout, Xcode, Command Line Tools or Rust. It is a separate clean
macOS host, not a separate physical Mac. All state was synthetic.

**Artifacts.** Both previews are Chromium 159.0.8154.34
(`4deb883708d3d25100c5aac2148aafc95dae95ac`). N is preview.9 (source `b6fdeea`): DMG 276,823,627 bytes, SHA-256
`efa0737977d51994351342fc7faf7000b2fcf2419491e4a900296ebfbdd96053`. N+1 is preview.11
(source `1e77d86`): updater ZIP 208,499,592 bytes, SHA-256
`36de91cc5ec4006e7ef9ee8746534ba5fe5db58bcfbf2680f2b67d2ee570510c`.

### Published bytes only

| Check | Result | Observed |
| --- | --- | --- |
| Download DMG and `SHA256SUMS` in Safari, no sign-in | Pass | Hash matches; download is quarantined |
| Finder copy to `~/Applications`, eject, `codesign --verify --deep --strict` | Pass | Ad-hoc signature, build 9 |
| First launch under Gatekeeper | Pass with fallback | Blocked as documented; launched after the bundle-scoped `xattr` fallback. **Open Anyway** not exercised |
| Bookmark, two tabs and startup setting across an N restart | Pass | State restored |
| Offline check | Pass | Menu shows the HTTPS error; browsing stays usable; next check succeeds once online |
| Startup discovery, download, verification, staging | Pass | Staged about 16 seconds after relaunch, no click, no token; `ready.json` matches the published feed's size and hash |
| Denied app-folder permission | Pass | Visible "Cannot stage beside the installed app" error; N relaunches with its tabs; app untouched; the retry installs once permission is restored |
| **Restart to Update**, N to N+1 | **Fail, 2 of 2** | Preview.11 starts, the helper rolls back 1.8 and 2.8 seconds later, preview.11 then crashes on the swapped bundle |
| State after that failure | Partly | Preview.9, bookmark and both tabs intact; previous app, profile snapshot and failed profile retained. No browser is left running, macOS shows "Stainless quit unexpectedly", and the updater then refuses preview.11 |
| Removal per the [guide](install-macos.md#remove-stainless) | Pass with gaps | Preferences file and crash reports were left behind; the guide now lists them |

**Cause of the failure.** The helper told the updater that the new browser had started as soon
as it asked macOS to launch it. The updater rolls back when a start was observed and no
browser holds the installation lock. A first launch of a new bundle took 4 to 6 seconds here
to take that lock, so a healthy launch looked like an exit. The helper now reports a start only
after a launched browser is gone (`components/updater/macos/launch_observation.swift`).

### Development evidence, not release evidence

The same published preview.9, feed, runner and preview.11 ZIP, with only the helper binary
replaced by one built from the fix and the app re-signed ad hoc:

| Check | Result | Observed |
| --- | --- | --- |
| **Restart to Update**, N to N+1 | Pass, 2 of 2 | `awaiting_launch` for 4 to 6 seconds, then `awaiting_health`, real 30-second marker, `healthy`; `observed_launch` stays false |
| State after update | Pass | Build 11 at the installed path, signature valid, bookmark and both tabs kept, previous app and profile snapshot retained, no crash report |
| New browser killed 5 seconds into startup | Pass | Rolled back within about 1 second; preview.9 relaunched with bookmark and tabs; failed profile retained |
| Sandbox and site isolation in installed preview.11 | Pass | All 6 renderers and 4 other helpers run with sandbox parameters, none with `--no-sandbox`; `chrome://process-internals` reports Site Per Process |
| Certificate validation in installed preview.11 | Pass | A self-signed HTTPS site is blocked with the interstitial; a valid one loads |
| Manual recovery after a rollback | Pass | Preview.11 installed from its verified DMG (230,803,920 bytes, SHA-256 `1278febdbde07247f6478a07962d0a08fef16dcb4710433d0968657007f38d54`) over the rolled-back state starts with the bookmark and tabs. Its menu keeps the old rollback as "Update error" although checks report current |
| Menu state | Pass | **Restart to Update** is disabled until an update is staged; published helpers show it enabled |

### Not covered

Interrupted download, the four-hour periodic check, managed roots, **Open Anyway**, Incognito
isolation, downloads, printing and background-traffic inspection were not run. The Keychain
prompt for **Stainless Safe Storage** appeared on every new build and was declined, so
encrypted cookies and saved passwords were not verified across the update. No bad payload was
published to the live feed. A separate physical Mac was not used.

## Evidence to attach to the epic

Record check time and official upstream URLs, N/N+1 release URLs, product versions/builds,
full source and Chromium revisions, final DMG/ZIP hashes, profile schemas, hardware/OS/arch,
installation origin and whether this was a separate user or host. Redact personal paths,
account identifiers and all credentials.

For each action above, record pass/fail/not run, observed status/error, state before/after,
retained recovery resources and limitations. Distinguish:

- implemented source and synthetic HTTPS/filesystem checks;
- built/packaged/published bytes from exact committed source;
- downloaded and installed release on the build Mac/user;
- separate clean-client automatic N-to-N+1, real browser restart, state preservation and recovery.

Do not infer a higher category from a lower one. Keep Phase 1 and broader capability issues
open until their [release-evidence contract](phase-one.md#release-evidence) is actually met.
