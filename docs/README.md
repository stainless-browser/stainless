# Stainless docs

Start with the [project README](../README.md) for an overview and quickstart. Each release after
preview.15 carries [its own offline copy](install-macos.md) as `stainless-docs.zip`. A page says
from which preview a newer feature is available.

## For users

| Page | What it covers |
| --- | --- |
| [Project status](status.md) | Published previews, unreleased source and open release gates |
| [Install, update and remove](install-macos.md) | Download, checksum, unsigned-app guidance, automatic updates, backups, recovery and removal |
| [Update mirrors](update-mirrors.md) | Optional HTTPS mirrors for updates when GitHub fails, their trust limits and how to run one |
| [Audit log](audit-log.md) | What Stainless records on this Mac, how it is encrypted and searched for secrets, signed bundles, and what the checks prove |
| [Update from a file](offline-updates.md) | Updating a Mac without internet access from downloaded, signed files |
| [Update signing](update-signing.md) | What signed updates prove, key setup, signing, rotation and recovery |
| [Feature availability](degoogling.md) | Removed Google services, replacement gaps and compatibility |
| [Threat lists and breach checks](threat-protection.md) | On-device phishing/malware domain blocking and opt-in password breach checks |
| [Risky downloads](risky-downloads.md) | Programs, installers and scripts wait until you keep them, and every file's checksum |
| [Ad and tracker blocking](ad-tracker-blocking.md) | Built-in EasyList and EasyPrivacy rules, regional lists, your own rules, 30-day site exceptions, and which rule blocked a request |
| [Allowed permissions](permission-list.md) | What you allowed sites to do, with dates, in one list with a Remove button |
| [Relay profile](relay-profile.md) | Browsing through the Tor network in a profile of its own. Experimental |
| [Your own VPN](vpn.md) | Connecting a profile to a VPN that you already have. Experimental |
| [Your own VPN server](vpn-server.md) | Running a WireGuard server for your own devices with Docker Compose |
| [Proxy and DNS](proxy-dns.md) | Your own proxy for a profile, what does not use it, and encrypted DNS |
| [Firewall](firewall.md) | Your own rules for what a profile may connect to, by name, address, port and site |
| [Certificate and connection details](connection-details.md) | Who vouches for a site, how it is encrypted, what was not checked, and warnings when a connection gets weaker |
| [Profiles, modes and recovery](profile-isolation.md) | Managed Standard/Incognito profiles, memory-only Guest, per-root Safe Storage keys, manual and automatic startup Safe Mode, backups, encrypted backup files and update recovery |
| [Private details on screen](screen-privacy.md) | Hiding tab titles, addresses, bookmarks and suggestions while others see your screen |
| [Spaces](spaces.md) | Named windows of a profile that you can switch between and reopen |
| [Sidebar layout](sidebar-layout.md) | Tabs in a sidebar in the color of the space, and the page in a rounded frame. Off by default |
| [Tree tabs](tab-tree.md) | Vertical tabs with the tabs that a page opened under it, which fold and close together |
| [Session restore](session-restore.md) | Loading restored tabs only when selected, and reviewing the previous session in Safe Mode |
| [New tab page](new-tab-dashboard.md) | Local page with quick searches, shortcuts and optional sections |
| [First-run setup](first-run-setup.md) | Optional, account-free setup for search, privacy, default browser and import |
| [Site compatibility](site-compatibility.md) | The Stainless user agent and expiring per-site Google Chrome identity overrides |
| [Saved-history privacy](history-privacy.md) | How saved history stays local |
| [Internal addresses](internal-urls.md) | `stainless://` pages and compatibility |
| [Stainless Search](search-aggregator.md) | Optional search page that merges results from sources you choose, sent straight from your Mac (*experimental*) |
| [Clean search results](clean-search.md) | Google, DuckDuckGo, Bing and Ecosia without ads, AI answers, suggestions and tracking links |
| [Resources](resource-overview.md) | What tabs and processes use, with safe sleep, wake, pause, resume and end-process controls, automatic tab sleep and an opt-in background tab memory limit |
| [Resource benchmark](benchmarks.md) | Memory, CPU and page-load comparison with Google Chrome on the same tabs, with the harness to reproduce it |
| [Import](import.md) | Bookmarks, history and form entries from Chrome, Edge, Brave, Firefox and others, with a preview |
| [Settings transfer](settings-transfer.md) | Exporting and importing an allowlist of settings with a preview |
| [Portable keymaps](keymaps.md) | Keyboard shortcut export, import and format |
| [Vim keys](page-keys.md) | Scroll, follow links and change tabs with single keys. Off by default |
| [Macros](macros.md) | Several steps under one name, from the command palette |
| [yt-tv](yt-tv.md) | Opening YouTube videos, playlists, channels and searches in your own yt-tv. Off by default |
| [File format schemas](schemas/README.md) | JSON Schemas, conformance cases and compatibility rules for keymaps, settings files and the update feed |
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
| [SBOMs](sbom.md) | The SPDX and CycloneDX files in each package: contents, checks and limits |
| [Phase 1 contract](phase-one.md) | Baseline architecture, process and storage boundaries, release evidence |
| [Architecture and threat model](architecture-threat-model.md) | Versioned map of processes, IPC, keys and data stores; threats with mitigations, tests and residual risks |
| [Vault checklist](vault-checklist.md) | What a person checks in real windows, about 20 minutes |
| [Sync design](sync-design.md) | Reviewed design of encrypted sync between your own devices through a server you run. In the app as an experiment |
| [Tor design](tor-design.md) | Reviewed design of the Relay profile, which browses through Tor and hides who you are |
| [VPN design](vpn-design.md) | Design for connecting a profile to your own VPN |
| [Sync protocol](sync-protocol.md) | The bytes of members, keys, batches and snapshots, for other clients and servers |
| [Sync server](sync-server.md) | Run your own server with Docker Compose. Experimental |
| [Vault design](vault-design.md) | Reviewed design, threat model and order of work of the [vault](vault.md) |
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
