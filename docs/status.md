# Project status

**Unsigned preview candidates are downloadable. Phase 1 verification is still in progress.**

This page summarizes what is published, what exists only in source and which release gates
remain open. [Releases](https://github.com/stainless-browser/stainless/releases) are the source of
truth for published versions; the linked docs hold the detailed evidence.

## Published previews

- The newest published download is **0.1.0-preview.11, build 11**, an unsigned, unnotarized
  Apple Silicon prerelease built on official Mac Stable Chromium **159.0.8154.34**
  ([release](https://github.com/stainless-browser/stainless/releases/tag/stainless-preview-v0.1.0-preview.11),
  2026-11-28, source `1e77d86`). Release CI re-verified its checksums, source tag,
  license/security policy, current Chromium Stable and dependency advisories before publishing.
  Beyond preview.10 it adds:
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
  [threat-list blocking and opt-in password breach checks](threat-protection.md), token-free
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
- Preview.11 passed the built-app browser smoke during packaging in an isolated macOS VM. Its
  published `release-status.json` marks clean-host install, installed N-to-N+1 update and
  installed failure recovery as not recorded.
- **Known issue: automatic updates from preview.9, preview.10 and preview.11 fail.** Their
  helper rolls a good update back while the new browser is still starting. Data is kept, but
  the new preview is then refused. [Install the newer preview by hand](install-macos.md#known-issue-automatic-updates-from-preview9-to-preview11).
- **0.1.0-preview.4** (Chromium 156.0.8078.80) also remains published.
  It lacks later Chromium security fixes; use it only as the N build of an update test.
  Local preview.5 to preview.7 candidates were never published.

Install, update and removal steps are in the [macOS install guide](install-macos.md).
A Homebrew cask is planned but not available yet; install from Releases.

## Current source

The default branch is versioned **0.1.0-preview.11, build 11**
([`chromium/manifest.json`](../chromium/manifest.json)), the source of the newest release.
Developers can opt in to a loopback [compile cache](compile-cache.md). Speech, PDF OCR and
[Web Push](web-push-self-hosting.md#browser-lifecycle-coverage) lifecycle coverage passes in an
isolated VM, and browser tests enforce the
[managed mode policy matrix](profile-isolation.md#managed-browsing-modes). The versioned
[architecture and threat model](architecture-threat-model.md) maps the current source.
Current source also fixes the false update rollback above and disables **Restart to Update**
until an update is staged. Installed previews get that fix only with a later preview.
An experimental, optional [Stainless Search](search-aggregator.md) page merges results from
sources the user confirms; DuckDuckGo stays the default engine.
A newer preview needs a fresh version and the [release process](releasing.md).

## Open release gates

An actual automatic N-to-N+1 update remains open
([#46](https://github.com/stainless-browser/stainless/issues/46)). The
[2026-12-11 run](update-verification.md#recorded-run-2026-12-11-preview9-to-preview11) on a
clean macOS VM recorded download, install, offline and denied-permission behavior, startup
discovery and staging for preview.9 to preview.11. The update itself failed twice with the
false rollback above. With only the helper replaced by the fixed one it passed, which is
development evidence, not release evidence.

Closing the gate needs a published preview that contains the fix as N and a later published
N+1, run through the [clean-user procedure](update-verification.md). Interrupted download, the
periodic check, managed roots, encrypted-data preservation and a separate physical Mac are
also unrecorded. Record results in
[epic #1](https://github.com/stainless-browser/stainless/issues/1). Local checks are not a
completed phase; see [the Phase 1 contract](phase-one.md#release-evidence).

## Scope

Phase 1 retains ordinary Chromium browsing. Encrypted profiles, custom privacy modes, Tor,
agents, enhanced DevTools, AI and clean-search transforms are later features, not current
privacy guarantees. Linux and Windows are later targets; mobile is outside v1. See the
[roadmap](roadmap.md) for delivery phases and non-goals.

Remaining open-source readiness work is tracked in
[#27](https://github.com/stainless-browser/stainless/issues/27).
