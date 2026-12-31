# Browsing through Tor: design

*Proposal from 31 December 2026, for review. Nothing here is built.* It covers
[#14](https://github.com/stainless-browser/stainless/issues/14): a convenient mode that sends a profile through the Tor
network, and a hardened mode that also tries to hide who you are. No code starts before the
[questions](#questions-for-the-review) are answered, because a mistake here can expose people.

## Design in short

| Topic | Proposal |
| --- | --- |
| First mode | A **Tor profile**: an ordinary profile whose websites load only through Tor. It hides your address, not your identity |
| Hardened mode | Not now. Its [conditions](#the-hardened-mode) come first. Until then, Stainless points to Tor Browser |
| Fixed for life | A profile is made as a Tor profile and stays one. No switch turns Tor off in it |
| Tor itself | The Tor Project's own program, pinned and checked, inside the app. Or a Tor that you already run |
| How pages use it | A helper on this Mac is the only proxy of the profile, as with [your own VPN](vpn-design.md) |
| Circuits | Each website gets its own, so two sites cannot link you by a shared exit |
| If Tor stops | Pages fail until it is back. Nothing falls back to a direct connection |
| `.onion` | Opens only in a Tor profile. Other profiles refuse it before any name lookup |
| Default | Off. Tor starts only when a Tor profile opens |

## What it can and cannot promise

The Tor Project [advises against](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/) using
Tor with any browser except Tor Browser. The reasons apply to Stainless: address leaks through DNS and
WebRTC, recognizable fonts and settings, and kept cookies. This design works on the first. It does not solve the others.

| Who | Tor profile |
| --- | --- |
| Your internet provider or Wi-Fi | Sees that you use Tor, not which sites. Bridges make the first harder to see |
| A website | Sees a Tor exit instead of your address. Can still recognize the browser, and you if you sign in |
| The exit relay | Sees the site's name, and everything on pages without HTTPS |
| Someone with your unlocked Mac | Sees the profile's history and cookies, as in any profile |
| Someone who watches both ends | Can match the traffic. Tor does not protect against this |

The app says this before a Tor profile is made: **"Hides your network address. Does not make you anonymous. If your
safety depends on it, use Tor Browser."**

## Why a separate profile

| Option | For | Against |
| --- | --- | --- |
| **A profile that is always on Tor** (proposed) | No cookie or sign-in from direct browsing ever travels through Tor, or the other way. No switch to forget | One more profile |
| A switch in any profile, like the VPN | Familiar | Old cookies identify you at once. A switch can be off when it matters |
| A private window with Tor | Nothing kept | Shares a process and settings with direct windows, which has caused leaks in other browsers |

Incognito windows of a Tor profile use Tor as well. [Always use Incognito](https://github.com/stainless-browser/stainless/issues/217)
can be turned on in it, for people who want nothing kept.

## How it works

```mermaid
flowchart LR
  subgraph Mac["This Mac"]
    Pages["Pages of the Tor profile"] --> Net["Network service: firewall, then proxy"]
    Net -->|"loopback, one-time password, circuit label"| Helper["Tor helper"]
    Browser["Browser process"] -->|"settings"| Helper
    Helper -->|"private socket"| Tor["Tor program"]
    Helper -->|"state"| Browser
  end
  Tor --> Relays["Bridge or guard, then relays"] --> Sites
```

1. Opening a Tor profile starts the helper. The helper starts Tor with a folder of its own for this profile.
2. The helper is an HTTP proxy with a new password for each start. Chromium has no password for SOCKS5, and Tor needs a label
   for each site, so the browser cannot talk to Tor directly.
3. The browser adds a random label for the website in the address bar to each connection. The label is never the
   name. The helper hands it to Tor, which keeps labels on
   [separate circuits](https://spec.torproject.org/socks-extensions.html).
4. Tor looks up every name. This Mac looks up none.
5. The helper follows Tor's start through its control socket and reports it. Tor ends when the helper ends.

**Two sites must never share a connection**, or the label means nothing. Chromium can keep connections apart by site
(`PartitionConnectionsByNetworkIsolationKey`), but does not by default. A Tor profile depends on it, so it refuses to load pages without it. Requests
that belong to no site each get a label of their own.

### Which Tor

| Option | For | Against |
| --- | --- | --- |
| **The Tor Project's program** (proposed) | What Tor Browser uses. Has bridges against blocking | Written in C. About 18 MB for each kind of Mac, compressed |
| [Arti](https://gitlab.torproject.org/tpo/core/arti), Tor in Rust | Fits our helpers. Could live inside one | Tor Browser does not use it yet. [Lacks](https://gitlab.torproject.org/tpo/core/arti/-/raw/main/doc/Compatibility.md) padding that hides some traffic patterns |
| Only a Tor that you run | Nothing to ship | Most people have none. Stainless cannot tell what it does |

The helper hides the choice from the browser, so a later move to Arti changes one program. Checked on 31 December 2026:
Tor 0.4.9.18 (BSD-3-Clause) in the Tor Expert Bundle 16.0.4, and Arti 2.9.0 (MIT or Apache-2.0).

- The build pins version and SHA-256, and a maintainer checks the Tor Project's signature when the pin changes.
- Our signature then covers the program. It goes into the [SBOM](sbom.md) and the license notices.
- **A security update of Tor needs a Stainless release within days.** This is a lasting duty. If a Tor version is
  known to be unsafe, the profile says so.
- Tor runs in a sandbox: its own folder, outgoing TCP, and nothing else of yours.

With your own Tor, you enter its SOCKS address, on this Mac only. A Tor elsewhere would see your traffic unprotected on the
way there. The state then shows less, because Stainless does not control that Tor.

## No way around it

Each row needs a test before the mode can be used by anyone.

| Way out | What closes it |
| --- | --- |
| Tor starting, stopped or crashed | The profile's only proxy refuses everything. The setting is part of the profile, not of the running helper |
| Someone else on the helper's port | The port is new for each start, and the profile is pointed at a dead address once the helper ends, as with the VPN |
| Name lookups | None for this profile: no system DNS, no encrypted DNS, no lookup ahead of a click, no lookup of aliases by the ad blocker |
| WebRTC | Turned off, not only limited to the proxy |
| HTTP/3 and WebTransport | Turned off. Tor carries TCP only |
| Local network and this Mac | Refused, also `localhost`: a page could otherwise learn about you there |
| Certificate checks | Any fetch for a certificate goes through Tor or does not happen |
| Site icons, spelling, translation, push messages, casting, web app updates | Through Tor, or turned off |
| Extensions | Own requests go through the same proxy. Extensions that change the proxy or talk to other programs are refused |
| Links to other apps (`mailto:`, `zoommtg:`) | Asked each time, with a warning that the other app does not use Tor |
| Downloads | Through Tor. A warning says that opening a file can contact the internet directly. Nothing opens by itself |
| A policy or an extension sets another proxy | The profile does not load pages and says why |
| VPN and own proxy | Not available in a Tor profile |

**What still connects directly:** updates of Stainless and the lists of dangerous sites. They belong to no profile and
carry nothing about it. They show that this address uses Stainless, not what a Tor profile does.

## With other features

| Feature | In a Tor profile |
| --- | --- |
| Vault | Locked out at first. Filling a password identifies you, so it needs a decision of its own |
| Sync | Off. The sync server would link both sides |
| Default search | DuckDuckGo's onion address, offered once. No other address is tried if it fails |
| [Search through Tor](search-aggregator.md#search-through-tor) | Uses the profile's Tor by itself |
| Local AI | Works, because it stays on this Mac. Cloud AI does not exist in Stainless. If it comes, it is off here |
| Agents and developer interception | Refused |
| Blocking, firewall | As in any profile. Own rules make you easier to recognize, and the page says so |
| History, bookmarks | Kept, as in any profile |
| Audit log | Records that Tor was turned on for a profile, stopped or failed. Never a site, a bridge or a circuit |

## What you see

- **A color and a sign** in every window of the profile, which other profiles cannot have.
- **The state**: starting with percent, connected, no connection, or Tor out of date. A page that fails says that Tor is the
  reason, with **Try again**. It never offers to open the page without Tor.
- **New circuit for this site**, which reloads the page.
- **New identity**, which closes the windows, deletes cookies, storage and cache of the profile, and starts new circuits.
- `.onion` in another profile: a page that offers to open it in a Tor profile, or explains how to make one. Today
  Stainless has no special treatment of `.onion`, so such a name can reach the DNS server. **This fix is useful alone.**

**The name.** The Tor Project's [trademark rules](https://www.torproject.org/about/trademark/) do not allow "Tor" in the name of a
product without permission, but allow a true description. Its onion logo needs permission too. So the mode needs a
name of its own, with "uses the Tor network" as the description and a notice that the project has no part in Stainless.
This page says "Tor profile" only as a working title.

## Bridges

Where Tor is blocked, a bridge is a way in that is not public. Three steps:

1. Paste a bridge that you were given.
2. Pick a kind that comes with Tor: obfs4, Snowflake or WebTunnel.
3. Ask the Tor Project's service for a bridge that works in your country. It has no published rules for other apps, so
   we ask first.

Whoever runs a bridge sees your address and that you use Tor, not the sites. The page says this before one is used. Bridges are secrets:
encrypted on disk, never in logs, exports or sync.

## The hardened mode

The issue asks for standard fingerprints, fixed window sizes, no traces, and the levels Standard, Safer and Safest. The parts
that make traces and leaks less likely can be built: a separate process, the RAM disk that
[Guest](profile-isolation.md#memory-only-guest) uses, no extensions, and switches for scripts, fonts and media.

**Looking the same as others cannot be built alone.** It works only if many people look exactly alike. Tor
Browser has these people, all on Firefox. A few users of a Chromium browser with a fixed fingerprint are easier to pick out, not
harder. A mode that claims more would be dangerous.

Proposal: do not start it until

1. the Tor profile has been in previews for some months without a leak,
2. someone from outside with experience in this field has reviewed it, and
3. we have an answer to the question whom its users would look like.

Until then, Stainless says **"Use Tor Browser"** where people look for this mode. #14 stays open for it.

## How it will be tested

Everything runs headless with a test network on this Mac: a stand-in for Tor that records what it is asked, and a watcher
that records every other connection and name lookup of the browser and its helpers.

| Test | Passes if |
| --- | --- |
| Each row of [the table above](#no-way-around-it) | The watcher sees nothing |
| Tor stopped, killed or frozen while a page loads | The page fails, and the watcher sees nothing |
| Helper killed, and another program takes its port | It gets no request |
| Restart after a crash, and lost settings | The profile comes back with Tor or not at all |
| Two sites, a frame of one in the other, a redirect | Labels differ for each site in the address bar |
| New identity | No cookie, cache entry or label from before |
| `.onion` in an ordinary profile | No lookup |
| Files | No visited name in logs, the audit log or other profiles |

One more check needs the real Tor network and a person: start, open a site and an onion site, change the circuit, use a bridge.
Comparing packets on a separate Mac comes before the "experimental" mark can go.

## Order of work

Each step is a change of its own and useful or harmless alone.

1. **`.onion` outside Tor** is refused before any lookup.
2. **Helper** with your own Tor, circuit labels and the stand-in for tests. Not reachable from the app.
3. **Profile** with every row closed and tested. From here it can be used, as an experiment, with your own Tor.
4. **Tor in the app**: pin, signature check, sandbox, SBOM, state.
5. **New circuit, new identity, onion search.**
6. **Bridges**, pasted first.
7. A decision about the hardened mode.

## Questions for the review

1. **Is one mode enough for now**, with the hardened mode held back until its three conditions are met? Proposed: yes.
2. **A profile that is always on Tor**, instead of a switch or a private window? Proposed: yes.
3. **Ship the Tor Project's program**, and promise a release within days of its security updates? Proposed: yes. The
   alternative is to support only a Tor that people run themselves.
4. **What is the mode called?** Proposed: "Relay profile", described as "uses the Tor network". We could also ask the Tor Project
   for permission to use its name.
5. **WebRTC off** in this mode, so calls in the browser do not work? Proposed: yes.
6. **Extensions**: allowed with a warning, or off? The issue allows them. Proposed: off at first, because each one makes you
   easier to recognize and is one more way out.
7. **Vault**: locked out, or usable after a warning? Proposed: locked out at first.
8. **Who can review it from outside** before the experimental mark goes?

## Sources

Read on 31 December 2026: the [Tor manual](https://gitlab.torproject.org/tpo/core/tor/-/raw/main/doc/man/tor.1.txt), the
[control protocol](https://spec.torproject.org/control-spec/commands.html),
[Tor Browser's protections](https://support.torproject.org/tor-browser/features/fingerprinting-protections/) and
[security levels](https://support.torproject.org/tor-browser/features/security-levels/), the
[bridge service](https://gitlab.torproject.org/tpo/anti-censorship/rdsys/-/raw/main/doc/moat.md), and leaks that Brave fixed in its own
Tor windows: [DNS lookups by the ad blocker](https://github.com/brave/brave-browser/issues/13527) and
[onion names in ordinary windows](https://github.com/brave/brave-browser/issues/14261).

Tor is a trademark of The Tor Project. Stainless is not affiliated with it, and the project does not endorse Stainless.
