# Stainless docs

Start with the [project README](../README.md) for an overview and quickstart. Each release after
preview.15 carries [its own offline copy](install-macos.md) as `stainless-docs.zip`. Pages marked
*current source* describe unreleased work that installed previews do not have yet.

## For users

| Page | What it covers |
| --- | --- |
| [Project status](status.md) | Published previews, unreleased source and open release gates |
| [Install, update and remove](install-macos.md) | Download, checksum, unsigned-app guidance, automatic updates, backups, recovery and removal |
| [Update mirrors](update-mirrors.md) | Optional HTTPS mirrors for updates when GitHub fails, their trust limits and how to run one (*current source*) |
| [Audit log](audit-log.md) | What Stainless records on this Mac, how it is encrypted and searched for secrets, signed bundles, and what the checks prove (*current source*) |
| [Update from a file](offline-updates.md) | Updating a Mac without internet access from downloaded, signed files (*current source*) |
| [Update signing](update-signing.md) | What signed updates prove, key setup, signing, rotation and recovery (*current source*) |
| [Feature availability](degoogling.md) | Removed Google services, replacement gaps and compatibility |
| [Threat lists and breach checks](threat-protection.md) | On-device phishing/malware domain blocking and opt-in password breach checks (*current source*) |
| [Ad and tracker blocking](ad-tracker-blocking.md) | Built-in EasyList and EasyPrivacy rules, regional lists, your own rules, 30-day site exceptions, and which rule blocked a request (*current source*) |
| [Certificate and connection details](connection-details.md) | Who vouches for a site, how it is encrypted, what was not checked, and warnings when a connection gets weaker (*current source*) |
| [Profiles, modes and recovery](profile-isolation.md) | Managed Standard/Incognito profiles, memory-only Guest, per-root Safe Storage keys, manual and automatic startup Safe Mode, backups and update recovery (*current source*) |
| [Session restore](session-restore.md) | Loading restored tabs only when selected, and reviewing the previous session in Safe Mode (*current source*) |
| [New tab dashboard](new-tab-dashboard.md) | Optional local page with recently closed tabs, bookmarks, downloads and privacy settings |
| [First-run setup](first-run-setup.md) | Optional, account-free setup for search, privacy, default browser and import (*current source*) |
| [Site compatibility](site-compatibility.md) | The Stainless user agent and expiring per-site Google Chrome identity overrides (*current source*) |
| [Saved-history privacy](history-privacy.md) | How saved history stays local (*current source*) |
| [Internal addresses](internal-urls.md) | `stainless://` pages and compatibility (*current source*) |
| [Stainless Search](search-aggregator.md) | Optional search page that merges results from sources you choose, sent straight from your Mac (*current source*, *experimental*) |
| [Resource overview](resource-overview.md) | Tab and process resources with safe hibernate, wake, end-process, pause and resume controls, automatic tab sleep and an opt-in background tab memory limit (*current source*) |
| [Resource benchmark](benchmarks.md) | Memory, CPU and page-load comparison with Google Chrome on the same tabs, with the harness to reproduce it |
| [Settings transfer](settings-transfer.md) | Exporting and importing an allowlist of settings with a preview (*current source*) |
| [Portable keymaps](keymaps.md) | Keyboard shortcut export, import and format (*current source*) |
| [File format schemas](schemas/README.md) | JSON Schemas, conformance cases and compatibility rules for keymaps, settings files and the update feed (*current source*) |
| [Self-hosted Web Push](web-push-self-hosting.md) | Optional, user-controlled push server fixture (*experimental*) |
| [Accessibility](../ACCESSIBILITY.md) | Guidelines, known limitations and how to report barriers |
| [Security policy](../SECURITY.md) | Supported versions and private vulnerability reporting |

## For contributors and maintainers

| Page | What it covers |
| --- | --- |
| [Contributing guide](../CONTRIBUTING.md) | Ways to help, setup, checks and pull requests |
| [Agent instructions](../AGENTS.md) | Rules and commands for coding agents |
| [Building on macOS](build-macos.md) | Requirements, commands, GUI-test isolation, CI, caches, Chromium maintenance and packaging |
| [Compile cache](compile-cache.md) | Opt-in, loopback, cache-only Siso action cache for faster local compiles |
| [Chromium update skill](../.github/skills/chromium-update/SKILL.md) | Runbook for Chromium pins, patch rebases and GN changes |
| [Releasing](releasing.md) | Maintainer release process: `scripts/release.sh` and release CI |
| [SBOMs](sbom.md) | The SPDX and CycloneDX files in each package: contents, checks and limits (*current source*) |
| [Phase 1 contract](phase-one.md) | Baseline architecture, process and storage boundaries, release evidence |
| [Architecture and threat model](architecture-threat-model.md) | Versioned map of processes, IPC, keys and data stores; threats with mitigations, tests and residual risks (*current source*) |
| [Update verification](update-verification.md) | Clean-user procedure for installed automatic updates |
| [Local services](local-services.md) | Local runtime integration, including page and search-result summaries, model status and build-only probes (*experimental*) |

## Planning and history

| Page | What it covers |
| --- | --- |
| [Roadmap](roadmap.md) | Delivery phases, global decisions, non-goals and working conventions |
| [Decisions Q&A](decisions-q-and-a.md) | Historical decision record; the roadmap wins on conflicts |
| [Zen UX research](zen-ux-research.md) | Adopt, defer and reject decisions from the Zen browser comparison for #33 |
| [Epic #1](https://github.com/stainless-browser/stainless/issues/1) | Execution checklist and phase status |

## Project policies

- [License](../LICENSE): Apache License 2.0
- [Security policy](../SECURITY.md)
- [Code of Conduct](../CODE_OF_CONDUCT.md)
- [Contributing guide](../CONTRIBUTING.md)
- [Accessibility](../ACCESSIBILITY.md)
