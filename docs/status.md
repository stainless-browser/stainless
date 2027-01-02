# Project status

**Unsigned preview candidates are downloadable. Phase 1 verification is still in progress.**

This page summarizes what is published, what exists only in source and which release gates
remain open. [Releases](https://github.com/stainless-browser/stainless/releases) are the source of
truth for published versions; the linked docs hold the detailed evidence.

## Published previews

- The newest published download is **0.1.0-preview.20, build 20**, an Apple Silicon prerelease
  built on official Mac Stable Chromium **160.0.8195.45**
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.20),
  2027-01-01, source `32b24dc`). The app is unsigned and unnotarized; its update feed is signed. It adds:
  - Experimental: a [Relay profile](relay-profile.md) that browses only through the Tor network, with security levels, bridges
    and scripts on single sites. It has no outside review: see [tests not run](#tests-not-run).
  - A [new tab page](new-tab-dashboard.md) with quick searches and your choice of sites and background.
  - [Clean search results](clean-search.md) on Google, DuckDuckGo, Bing and Ecosia.
  - [Third parties kept apart](profile-isolation.md#third-parties-on-websites) on different websites, with third-party cookies blocked by default.
  - [Bookmarks, tabs](profile-isolation.md#bookmarks-and-tabs) and [history](profile-isolation.md#history) saved only encrypted.
  - [Always use Incognito](profile-isolation.md#always-use-incognito) for a profile, and [moving a tab](profile-isolation.md#moving-a-tab-to-or-from-incognito) to Incognito or back.
  - [Private details hidden](screen-privacy.md) while others see the screen, and a [preview before an import](import.md) from more browsers.
  - [Spaces](spaces.md) in the toolbar, and optional [tree tabs](tab-tree.md), [Vim keys](page-keys.md) and [macros](macros.md).
  - [Onion addresses](proxy-dns.md#onion-addresses) refused outside Tor before any DNS server, proxy or search engine learns the name.
  - A search in the [vault](vault.md), which never shows a saved password, and one look for all Stainless pages.
  - Updates straight to the newest version, and [patches](update-signing.md#patches) for the updates after this one.
- **0.1.0-preview.19**, build 19
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.19),
  2026-12-30, source `72bdae7`), added:
  - Experimental: [your own VPN](vpn.md) for a profile, and [sync](sync-design.md) of bookmarks, some settings, shortcuts and the
    vault through [your own server](sync-server.md). Neither has a finished check: see [tests not run](#tests-not-run).
  - The vault [fills one-time codes](vault.md#one-time-codes-on-websites) into the pages of the item's exact address.
  - Incognito windows can [fill from the vault](vault.md#in-incognito) if you turn that on. They never save to it.
  - The vault's recovery key can be [split into parts](vault.md#a-recovery-key-in-parts): any 2 of 3, or any 3 of 5.
  - [Encrypted backup files](profile-isolation.md#encrypted-backup-files) of a whole profile.
  - [Stainless Search](search-aggregator.md) can test your SearXNG instance, choose what it is asked for, and search through
    your own Tor.
- **0.1.0-preview.18**, build 18
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.18),
  2026-12-26, source `7b205d5`), added an encrypted [vault](vault.md) for passwords, passkeys, one-time codes, API tokens, cards, addresses,
  SSH keys, client certificates and notes. It opens with Touch ID, a passphrase or a recovery key. Most of what
  it does in a real window [still has to be checked by hand](vault-checklist.md).
- **0.1.0-preview.17**, build 17
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.17),
  2026-12-25, source `1c217ab`), added:
  - [Built-in ad and tracker blocking](ad-tracker-blocking.md) on every site by default, with your own rules,
    optional [regional lists](ad-tracker-blocking.md#regional-lists) and a list of what was blocked on each page.
  - [Certificate and connection details](connection-details.md) with warnings for weaker connections.
  - An encrypted [audit log](audit-log.md) of update decisions, profile changes and changed privacy settings,
    with signed export.
  - [Updates from a file](offline-updates.md) for Macs without internet access.
  - The [network rate per process](resource-overview.md#what-the-page-shows) in the resource overview.
  - An [update notice](install-macos.md#restart-from-the-browser) on the app menu button that stays after the
    update bar is closed.
  - The three-dot menu has the commands of Stainless in [one group](build-macos.md#three-dot-menu).
  - Estimated battery use and site storage in the [resource overview](resource-overview.md#what-the-page-shows).
  - A local [new tab page](new-tab-dashboard.md) with quick searches.
  - [Stricter connection rules](connection-details.md#stricter-rules-in-private-modes) in managed Incognito and Guest.
  - One [list of what you allowed sites to do](permission-list.md).
  - Downloaded [programs, installers and scripts](risky-downloads.md) wait until you keep them, and the
    downloads page shows each file's SHA-256.
  - [Your own proxy](proxy-dns.md) for each profile.
  - [Firewall rules](firewall.md) for each profile.
  - [Spaces](spaces.md): named windows that you can switch between and reopen.

  Release CI re-verified checksums, the feed signature, SBOMs, source tag, license/security policy,
  current Chromium Stable and dependency advisories.
- **0.1.0-preview.16** is built on the same Chromium
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.16),
  2026-12-24, source `dccebeb`). It added:
  - [Signed updates](update-signing.md). It is the first preview that refuses an update without a
    valid Stainless signature. The step from preview.15 or earlier to it is not protected that way.
  - Optional [update mirrors](update-mirrors.md), used only when GitHub fails. The mirror dialog
    wrongly says that updates are not signed yet.
  - Update checks without a token read GitHub's public release feed instead of its API, so they no
    longer share the API's anonymous rate limit.
  - The version's [documentation as an offline file](install-macos.md), `stainless-docs.zip`.
- **0.1.0-preview.15** is built on the same Chromium
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.15),
  2026-12-19, source `e222df2`). It added:
  - A [What's New page](install-macos.md#whats-new) that opens once after an update, and a
    **Restart to Update** button [in the browser](install-macos.md#restart-from-the-browser).
  - A [separate encryption key](profile-isolation.md#moving-to-a-new-key) for profiles that
    still shared one. Preview.14 and earlier refuse to start a profile that moved.
  - The updater retries a failed recovery check instead of staying on "Update error".
- **0.1.0-preview.14** is built on the same Chromium
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.14),
  2026-12-19, source `741bf65`). It added:
  - The updater waits for an exiting browser to release its profile lock before installing.
  - [SPDX and CycloneDX SBOMs](sbom.md) with the release files.
  - A build with Xcode and SDK 27.3. whisper.cpp 1.9.5 ships with a reviewed, expiring
    [exception for CVE-2026-150756](local-services.md), which its runtime cannot reach.
- **0.1.0-preview.13** is built on Chromium 160.0.8195.19
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.13),
  2026-12-13, source `5e55de0`). It is preview.12 with only the version changed, published as
  the N+1 of the first passing automatic update.
- **0.1.0-preview.12** (2026-12-13, source `d766c89`) moves to Chromium 160.0.8195.19 and adds:
  - The fix for the false update rollback in preview.9 to preview.11, and **Restart to
    Update** stays disabled until an update is staged.
  - An experimental, optional [Stainless Search](search-aggregator.md) page.
- **0.1.0-preview.11** (2026-11-28, source `1e77d86`, Chromium 159.0.8154.34) added:
  - A fix for the New Tab page's "Aw, Snap! Error code: 6" crash in preview.9 and preview.10.
    Builds no longer turn DCHECKs into crashes or apply Chromium's bot-only field-trial
    testing config ([release arguments](build-macos.md#sources-caches-and-pins)).
  - The Stainless version and build first on the About and `chrome://version` pages.
  - [Automatic Safe Mode](profile-isolation.md#automatic-safe-mode-after-repeated-failed-startups)
    after two failed startups, Safe Mode
    [review of the previous session](session-restore.md#review-the-previous-session-in-safe-mode),
    and restored tabs that [load only when selected](session-restore.md).
  - Optional account-free [first-run setup](first-run-setup.md), a distinct Stainless user
    agent with expiring per-site [Google Chrome identity overrides](site-compatibility.md) and
    [settings transfer](settings-transfer.md) of an allowlist of settings after a preview.
  - Resource overview [manual controls](resource-overview.md#manual-controls) to hibernate,
    wake or end this window's tabs and renderers, [pause](resource-overview.md#pause-and-resume),
    an opt-in [background tab memory limit](resource-overview.md#background-tab-memory-limit)
    and [automatic tab sleep](resource-overview.md#automatic-tab-sleep) after 1 hour hidden.
  - A separate [Safe Storage Keychain item](profile-isolation.md#per-root-safe-storage-keys)
    for each new profile root.
  - Opt-in [local summaries](local-services.md#local-page-and-search-result-summaries) of the
    current page or a search results page, with numbered citations and nothing sent off the
    Mac. The fifteen optional [local model packs](local-services.md#published-model-packs) are
    downloadable after consent.
  - llama.cpp v1.1.0, Tesseract 5.5.5 and a fixed Leptonica commit for CVE-2026-137057,
    CVE-2026-137567, nine Tesseract advisories and CVE-2026-137063
    ([local services](local-services.md#image-description-feasibility)).
- **0.1.0-preview.10** (2026-11-25, source `618cace`) is preview.9 with the repository's links
  and model downloads pointed at `stainless-browser/stainless`.
- **0.1.0-preview.9** (2026-11-25, source `b6fdeea`) added on-device
  [threat-list blocking and opt-in password breach checks](threat-protection.md),
  token-free
  updates from public releases, a [memory-only managed Guest](profile-isolation.md#memory-only-guest),
  a one-color S in the menu bar and llama.cpp b12603 for CVE-2026-133710. Its updater lists
  releases by the repository's numeric GitHub ID, so it follows the move to
  `stainless-browser/stainless`.
- **0.1.0-preview.8** (Chromium 158.0.8127.37) remains published. Its updater can't follow
  the repository move; install preview.9 or later by hand.
- Beyond the de-googled preview.4 baseline, preview.8 adds:
  - Removed service settings and managed Standard/Incognito modes, with a native profile
    chooser, cold backup and clone-restore ([profile isolation](profile-isolation.md)) and
    explicit managed [startup Safe Mode](profile-isolation.md#managed-startup-safe-mode).
  - A local, keyboard-first [browser command palette](build-macos.md#browser-command-palette),
    a native [profile shortcut editor](build-macos.md#profile-keyboard-shortcuts) and
    [portable keymaps](keymaps.md).
  - A read-only [resource overview](resource-overview.md),
    [local-only saved history](history-privacy.md) and
    [Stainless internal addresses](internal-urls.md).
  - Experimental, opt-in native [Web Push](web-push-self-hosting.md) and
    [local services](local-services.md).
- **Preview.8 and earlier have no replacement for Google-backed threat/reputation and
  password-leak checks**, and no preview replaces download reputation. Read
  [removed services, compatibility and replacement gaps](degoogling.md) before using them.
- Preview.12 and preview.13 passed the built-app browser smoke during packaging in an
  isolated macOS VM. The installed preview.12 to preview.13 update passed on a clean macOS VM
  ([2026-12-13 run](update-verification.md#recorded-run-2026-12-13-preview12-to-preview13)).
- Preview.14 to preview.20 passed the headless built-app smoke during packaging on
  the maintainer's Mac. No native browser GUI test run or installed update is recorded for them.
- **Known issue in preview.12 and preview.13:** an automatic installation can stop with
  "Chromium singleton ownership is present" if it starts as the browser quits; choose
  **Restart to Update** to retry ([details](install-macos.md#known-issue-chromium-singleton-ownership-is-present)).
- **Known issue: automatic updates from preview.9, preview.10 and preview.11 fail.** Their
  helper rolls a good update back while the new browser is still starting. Data is kept, but
  the new preview is then refused. [Install the newer preview by hand](install-macos.md#known-issue-automatic-updates-from-preview9-to-preview11).
- **0.1.0-preview.4** (Chromium 156.0.8078.80) also remains published.
  It lacks later Chromium security fixes; use it only as the N build of an update test.
  Local preview.5 to preview.7 candidates were never published.

Install, update and removal steps are in the [macOS install guide](install-macos.md).
A Homebrew cask is planned but not available yet; install from Releases.

## Only in current source

Not in a published download yet:

- Stainless settings in their own group of the settings menu, and a mark on single Stainless settings between
  Chromium's.
- [Your own shortcuts](new-tab-dashboard.md#your-own-shortcuts) on the new tab page.
- [Resources](resource-overview.md) as a page in the look of the others, instead of a window.
- Memory and CPU of the window on the [new tab page](new-tab-dashboard.md#customize), and background extensions on the
  Resources page.
- [Sidebar layout](sidebar-layout.md): tabs in the color of the space and the page in a rounded frame, off by default.
- [Watch in yt-tv](yt-tv.md): YouTube videos, playlists, channels and searches in your own yt-tv, once you turn it on.

## Current source

The default branch is versioned **0.1.0-preview.21, build 21**
([`chromium/manifest.json`](../chromium/manifest.json)), prepared for release.
It pins Chromium **160.0.8195.45**
([record](build-macos.md#move-to-1600819545)).

The unpackaged build of the current source passed the headless browser smoke on the maintainer's Mac on
2 January 2027, and unlocking the vault with Touch ID was checked by hand. What was not run is
listed under [tests not run](#tests-not-run).

Developers can opt in to a loopback [compile cache](compile-cache.md). Speech, PDF OCR and
[Web Push](web-push-self-hosting.md#browser-lifecycle-coverage) lifecycle coverage passes in an
isolated VM, and browser tests enforce the
[managed mode policy matrix](profile-isolation.md#managed-browsing-modes). The versioned
[architecture and threat model](architecture-threat-model.md) maps the current source.
The next preview follows the [release process](releasing.md).

## Tests not run

Tests that open windows do not run on the maintainer's desktop. They need a separate Mac or a macOS VM.
Open for the current source:

- The native browser tests for the network rate, the update notice, the battery and site storage columns,
  the encryption rules of each mode, the spaces, and Always use Incognito from the Dock, New Window, New Tab, a link from another
  app, a second start, a bookmark and a web app. They compile. The smoke covers its other ways to open a page: links, redirects,
  typed addresses, a file, a start with an address, a restart after a crash and lost settings.
- The native browser tests for the address bar icon, list and original page of clean search results. They compile. The
  rules for Google, DuckDuckGo and Ecosia on their real pages, which ask a test browser to prove that it is human.
- A changed privacy setting reaching the audit log of an installed app. Both halves have tests; test
  browsers never write to the real log.
- [Third parties kept apart](profile-isolation.md#managed-browsing-modes) on real websites with embedded sign-ins, and the icon
  that allows them in the address bar of a real window. The smoke uses synthetic sites.
- A SOCKS5 or HTTPS proxy, and a proxy that asks for a password. The smoke uses an HTTP proxy.
- Stainless Search with a SearXNG instance at a real onion address, and through Tor with a certificate that the user added.
  The smoke uses a synthetic SOCKS server. Tried by hand on 2026-12-30: Wikipedia through the real Tor network, an onion
  address that is not SearXNG, and [stainless-searxng](https://github.com/stainless-browser/stainless-searxng) on the same Mac
  with its Tor route, also with Tor stopped.
- Updating with a [patch](update-signing.md#patches) of the app in `/Applications`, and between two real versions with
  different Chromium versions. Copies of preview.16 and preview.18 were updated to preview.19 this way, in a folder of their own,
  from a synthetic server; a changed Chromium version is covered with synthetic apps.
- [`stainless://` addresses](internal-urls.md) in the address bar of a real window: suggestions, copying, link previews, and
  commands such as `stainless://restart`. The smoke opens the pages and compares the address that they get; browser tests cover the
  rest but open windows.
- Moving a tab to Incognito and back from its menu. When it is offered has unit tests, and the native browser test for what goes along
  compiles.
- Running macros from the command palette. Reading and saving them is tested, and the native browser test compiles.
- Vim keys with a real keyboard, other keyboard layouts, and how the labels look. The keys themselves run in the smoke test.
- Tree tabs in a real window: the steps, folding, dragging and the menu. The tree itself has unit tests, and the native browser test
  compiles.
- Importing from a real browser, and from a bookmarks file. The smoke imports from a made-up Chrome profile. The page test for the
  dialog was updated but not run, because it opens a window.
- Hiding private details on the screen: in a real window, and with a real screen share. The rules, suggestions and window titles have
  unit tests, and the native browser test compiles.
- The [encrypted history](profile-isolation.md#history) with a real Keychain, one that refuses the key, a very large history and a
  full disk. The smoke uses a test Keychain. A crash in the middle of a change has a unit test.
- The [sandbox for listing and creating profiles](profile-isolation.md#listing-profiles-without-reading-them) from the chooser's
  window, and with the real audit log. The program itself is tested in the sandbox.
- Use per space in the resource overview, and tab sleep pausing a tab that was used, with a real page. The rules have unit tests and
  the native browser test compiles.
- Spaces on the new tab page in a real window. The smoke test shows one there, closes it and opens it again.
- The spaces button in the toolbar of a real window, its menu, and moving tabs to a space. Tests cover what it says and lists; the
  native browser test for moving tabs compiles.
- The [sidebar layout](sidebar-layout.md) in a real window: a real pointer at the edge, dragging favorites and tabs into folders, switching
  between several spaces with the dots, full screen, split view, the side panel and VoiceOver. Tests and pictures without
  windows cover the look, the colors, hiding and the folders.
- [yt-tv](yt-tv.md) itself with real results, and a search typed in the address bar. Tests use a stand-in.
- The VPN's sign in the toolbar of a real window. Tests cover when it shows and what it says.
- The [VPN](vpn.md) with a real provider, a change of network, sleep, and in real windows. The program was tried by hand with
  the [WireGuard server from the docs](vpn-server.md), in Docker on the same Mac, also with a restart of the server. The smoke
  runs a WireGuard server on the same Mac. It covers pages, Incognito, WebRTC, a server that stops answering, a program
  that ends, and a restart. Two profiles at the same time are tested only without windows.
- The [Relay profile](relay-profile.md) on the real Tor network, for what the trial on 2026-12-31 left out: a new circuit, a new identity,
  each level and kind of bridge. That trial, without windows,
  opened a site, an onion site and DuckDuckGo's onion address. The program that asks the Tor Project for bridges got obfs4, WebTunnel and
  Snowflake bridges from the real service on 2027-01-01; the button itself was tested only with stand-ins. In real windows: the notice, the button and its menu, the question before a site may run scripts, a new
  security level, which the smoke saves and then starts by itself, the violet color, the questions
  before a download or another app, the reminder before signing in, moving a window to another display, a display with one pixel
  per point, and VoiceOver. Its values on two different Macs, the same fonts from macOS 13 to 26, and fonts that the user installed.
  On 2027-01-01, the real Tor and `lyrebird` reached an obfs4 bridge that ran on the same Mac. The smoke uses a stand-in for the Tor network and watches every connection of the browser.
- That WebRTC calls stay inside the proxy. A test covers the setting, not a call.
- Firewall rules with a real call, a WebTransport server, a WebSocket or an extension. The smoke covers
  pages, requests of pages and whether a call finds addresses.
- On screen: the **Activity** menu and its dialogs, the certificate **Connection** tab and warnings, the
  own rules and regional lists in Settings, the list of blocked sites in the address bar, the update
  import dialog, the update notice, the battery and site storage columns, the new tab page,
  the glass look of Stainless pages in a window, the
  question before an unencrypted site in private modes, the list of allowed permissions with a real device
  in it, the warning for a held download in the toolbar, the proxy setting, the firewall rules and the
  space prompts and menus, and the bar that says why a profile opened Incognito after its settings were lost.
- A breach check of the vault's passwords against the real Have I Been Pwned service.
- With the vault's Touch ID prompt: opening a note, changing how the vault opens and deleting it in a
  real window. Also choosing one of its passwords in a login form, also one inside another site's page, its other rows there (unlock, add this site,
  lookalike warning), the save prompt, a one-time code, filling in Incognito, one of its addresses, also with an email alias, or cards in a form, importing saved passwords and deleting them, choosing a file to import,
  exporting, and copying or showing a value, such as a card's number. Making and using a passkey in the dialog of a real website too, also one that is only on this Mac, and
  that macOS asks only once for it. Also `ssh` and `git` with a key of the vault, with a real prompt, and a website that asks for one of its client certificates. These need a person: [the checklist](vault-checklist.md). The
  vault's menu items and locking when the Mac sleeps, the screen locks or the user switches need one too; tests
  send those events themselves.
- An [encrypted backup](profile-isolation.md#encrypted-backup-files) of a real profile: the dialogs in the app, the macOS question for its
  Keychain keys, and saved passwords and cookies in the browser after a restore, best on another Mac.
- [Sync](sync-design.md) from the browser through a proxy, with a firewall rule for the server, or to a public domain with
  a real certificate. The headless smoke connects `stainless://sync` to a real server on the same Mac, without a proxy or HTTPS,
  and checks that bookmarks and a setting reach it encrypted, and that a deleted bookmark can be restored. It also joins the group of the command-line client, and brings a group back with its recovery key. Turning on sync of the vault is
  checked up to the question for Touch ID, not after it, so no two real vaults synced through the browser either. Two real browsers never synced
  with each other: tests connect two bookmark models with the real merging code. **Add a device** and **Remove** ask for Touch ID, so
  they need a person, as does the question before many deletions. The smoke shows **Conflicts** made-up data, because only two browsers can make a real one.

## Open release gates

The published preview.12 to preview.13 automatic update passed on a clean macOS VM
([2026-12-13 run](update-verification.md#recorded-run-2026-12-13-preview12-to-preview13)):
startup discovery, staging, restart, health confirmation and bookmark/tab preservation, after
one retry for the profile-lock race above. The
[2026-12-11 run](update-verification.md#recorded-run-2026-12-11-preview9-to-preview11)
covers offline and denied-permission behavior and the failed preview.9 to preview.11 update.

Still unrecorded: interrupted download, the periodic check, managed roots, an installed failed
launch rollback with a published pair, **Open Anyway**, and a separate physical Mac. Record results in
[epic #1](https://github.com/stainless-browser/stainless/issues/1). Local checks are not a
completed phase; see [the Phase 1 contract](phase-one.md#release-evidence).

## Scope

Phase 1 retains ordinary Chromium browsing. Encrypted profiles, custom privacy modes, Tor,
agents, enhanced DevTools, and AI are later features, not current
privacy guarantees. Linux and Windows are later targets; mobile is outside v1. See the
[roadmap](roadmap.md) for delivery phases and non-goals.

Remaining open-source readiness work is tracked in
[#27](https://github.com/stainless-browser/stainless/issues/27).
