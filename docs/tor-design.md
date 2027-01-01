# Browsing through Tor: design

*Design from 31 December 2026, [reviewed](#decisions-from-the-review) the same day. Steps 1 to 6 are built, as the experimental
[Relay profile](relay-profile.md). Step 3 of the [bridges](#bridges) is not.* It covers
[#14](https://github.com/stainless-browser/stainless/issues/14): a mode that sends everything through the Tor network
and also hides who you are, as far as a browser can.

## Design in short

| Topic | Choice |
| --- | --- |
| Mode | One: the **Relay profile**, which "uses the Tor network". It hides your address and who you are |
| Who you are | Every Relay profile [looks the same](#hiding-who-you-are) to websites, and nothing is kept when it closes |
| Fixed for life | It is always on Tor. No switch turns Tor or the protections off in it |
| Tor itself | The Tor Project's own program, pinned and checked, inside the app. Or a Tor that you already run |
| How pages use it | A helper on this Mac is the only proxy of the profile, as with [your own VPN](vpn-design.md) |
| Circuits | Each website gets its own, so two sites cannot link you by a shared exit |
| If Tor stops | Pages fail until it is back. Nothing falls back to a direct connection |
| `.onion` | Opens only in a Relay profile. Other profiles refuse it before any name lookup |
| Default | Off. Tor starts only when a Relay profile opens |

## What it can and cannot promise

| Who | What they learn |
| --- | --- |
| Your internet provider or Wi-Fi | That you use Tor, not which sites. Bridges make the first harder to see |
| A website | A Tor exit instead of your address, and that this is a Relay profile. Not which one, and not that you came back, unless you tell it |
| Two websites that compare notes | Not that both visitors were you: each has its own circuit, cookies and storage |
| The exit relay | The site's name, and everything on pages without HTTPS |
| Someone with your unlocked Mac, later | That Tor was used, and files you saved. Not which sites |
| Someone who watches both ends | Can match the traffic. Tor does not protect against this |

**The weak point is the number of users.** Looking the same hides you among the people who use this mode, and at first
they are few. Tor Browser has far more. The Tor Project
[advises against](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/) using Tor with any other
browser, because of leaks, recognizable settings and kept cookies. This design answers each of them, but cannot
bring the crowd.

**Some things no browser can hide**: signing in, your name in a form, what you write and how, and a file with your name in it.

The app says before the first use: **"Hides your address, and makes you look like everyone else who uses this mode. That is
still a small group. If your safety depends on it, use Tor Browser."** The word "anonymous" is not used.

## Why a separate profile

| Option | For | Against |
| --- | --- | --- |
| **A profile that is always on Tor** (chosen) | No cookie or sign-in from direct browsing ever travels through Tor, or the other way. No switch to forget | One more profile |
| A switch in any profile, like the VPN | Familiar | Old cookies identify you at once. A switch can be off when it matters |
| A private window with Tor | Quick to open | Shares a process and settings with direct windows, which has caused leaks in other browsers |

It runs as its own browser process, on the RAM disk that [Guest](profile-isolation.md#memory-only-guest) uses.

## Hiding who you are

Two ways exist: give everyone the same values, or give everyone random ones. **This mode gives the same values**, because
random values that no real computer has are a mark of their own. All parts are on from the start. None can be turned off
alone, because every difference makes you easier to find.

### The same for everyone

| What a page can read | What it gets |
| --- | --- |
| Browser and system | Chrome's user agent and client hints of this version, on a Mac. No "Stainless" |
| Language and time zone | US English and UTC, also in what the browser sends |
| Window and screen | The page area is rounded down to steps of 200 by 100 pixels, with an empty margin. The screen is reported as that size |
| Fonts | One fixed list that every supported macOS has. Fonts that you installed do not exist |
| Processor, memory, graphics card, battery, network type | Fixed values, or not available |
| Drawing that is read back (canvas) | Refused, with the error for pictures of other sites, as the result differs by Mac |
| Sound that is read back (audio) | Empty, for the same reason |
| WebGL and WebGPU | Off |
| Cameras, microphones, voices, sensors, game controllers, USB, Bluetooth | None |
| Clocks | Rounded, so that timing says less about the Mac |
| Dark mode, reduced motion, contrast, text size | Fixed values. Page zoom works, because people need it to read. A site can notice it, and the browser says so |
| Location, notifications and other permissions | Refused without asking |

Fixed values: 8 processor cores, 8 GB of memory, an Apple processor, macOS 15.0, a 4G connection. A page can always
measure more, for example how fast the Mac is. The language and the time zone are those of the whole
browser, so its own menus and times are in English and UTC too.

The screen also has fixed values: position 0, two pixels per point, 24 bits of color, sRGB, 60 Hz. Pages see the
standard accent color and scroll bars that take no space, whatever the settings and the mouse of the Mac are. Two
things stay visible. A window smaller than one step keeps its size. And on a display with one pixel per point, thin
lines are still drawn for that display, so a page that measures them can tell it from the fixed value.

Fonts by name come from a list of about 90 families, and only from the files of macOS itself. For other characters
macOS picks one of its own fonts, which can differ between versions of macOS. Sound plays, but what a page reads back
or records is silence, and audio worklets are missing. Every output device is a stereo one at 48 kHz with the same
delay. Clocks, dates and the times of events move in steps of 16 ms, about one frame. The number of frames per second
stays visible, and so does the speed of the Mac.

### Nothing that links visits

- Cookies, storage, cache, connections and circuits are separate for each site in the address bar. Cookies of other sites are
  blocked.
- Links to another site send no address of the page before.
- Everything lives in memory: history, cookies, cache, open tabs. Closing the last window ends it.
- **Tor's choice of its first relay is kept on disk**, with nothing about sites. Choosing a new one each time would make it more
  likely to meet a bad one.
- Bookmarks and passwords from other profiles do not exist here.
- [Blocking](ad-tracker-blocking.md) is on with the standard lists. Own rules and per-site exceptions are not available, because they show.

### Levels

One choice for the whole profile, which starts it anew: **Standard**; **Safer**, without scripts on pages without HTTPS, without
the fast script compiler and with media only on a click; **Safest**, without scripts at all. A level can be seen by sites, so
the page says that Standard has the largest group.

In Safest, the user can allow scripts on single sites, in memory only. This makes the user easier to recognize, so the app says it
before each one and next to the list. An exception follows the site in the address bar, and needs HTTPS or an onion address. It is one
more value in the built-in policy, because a policy cannot be overridden by a site setting. Safer has no exceptions:
it already runs scripts wherever one would be possible.

The choice is in a small file next to Tor's folder, because the profile itself is erased. Built-in policies apply it, and a
feature of the page engine for media. If the file cannot be read, the profile has
no network and no scripts: a user who chose another way to Tor may not be safe with the usual one.

## How it works

```mermaid
flowchart LR
  subgraph Mac["This Mac"]
    Pages["Pages of the Relay profile"] --> Net["Network service: firewall, then proxy"]
    Net -->|"loopback, one-time password, circuit label"| Helper["Tor helper"]
    Browser["Browser process"] -->|"settings"| Helper
    Helper -->|"private socket"| Tor["Tor program"]
    Helper -->|"state"| Browser
  end
  Tor --> Relays["Bridge or guard, then relays"] --> Sites
```

1. Opening a Relay profile starts the helper. The helper starts Tor with a folder of its own for this profile.
2. The helper is an HTTP proxy with a new password for each start. Chromium has no password for SOCKS5, and Tor needs a label
   for each site, so the browser cannot talk to Tor directly.
3. The browser adds a random label for the website in the address bar to each connection. The label is never the
   name. The helper hands it to Tor, which keeps labels on
   [separate circuits](https://spec.torproject.org/socks-extensions.html).
4. Tor looks up every name. This Mac looks up none.
5. The helper follows Tor's start through its control socket and reports it. Tor ends when the helper ends.

**Two sites must never share a connection**, or the label means nothing. Chromium can keep connections apart by site
(`PartitionConnectionsByNetworkIsolationKey`), but does not by default. Stainless turns it on for [every profile](profile-isolation.md#third-parties-on-websites). The Relay profile depends on it, so it refuses to load pages without it. Requests
that belong to no site each get a label of their own.

### Which Tor

| Option | For | Against |
| --- | --- | --- |
| **The Tor Project's program** (chosen) | What Tor Browser uses. Has bridges against blocking | Written in C. About 18 MB for each kind of Mac, compressed |
| [Arti](https://gitlab.torproject.org/tpo/core/arti), Tor in Rust | Fits our helpers. Could live inside one | Tor Browser does not use it yet. [Lacks](https://gitlab.torproject.org/tpo/core/arti/-/raw/main/doc/Compatibility.md) padding that hides some traffic patterns |
| Only a Tor that you run | Nothing to ship | Most people have none. Stainless cannot tell what it does |

The helper hides the choice from the browser, so a later move to Arti changes one program. Checked on 31 December 2026:
Tor 0.4.9.18 (GPL-3.0 in this build) in the Tor Expert Bundle 16.0.4, and Arti 2.9.0 (MIT or Apache-2.0).

- The build pins version and SHA-256, and a maintainer checks the Tor Project's signature when the pin changes.
- Our signature then covers the program. It goes into the [SBOM](sbom.md) and the license notices.
- Tor itself has a BSD license, but this build is under the GPL 3, because of the puzzles that protect onion services from
  floods. It runs as a program of its own, so the license of Stainless stays. Each release has the sources of Tor, OpenSSL and
  libevent next to it, and the app has the license (`TOR-NOTICES.txt`).
- For a new version: check the signature of the archive with the Tor Browser signing key
  (`EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290`), put version, addresses and SHA-256 of the archive and of the three
  sources into [`bundle.json`](../components/tor/bundle.json), and run
  `cargo test -p xtask the_pinned_program_runs -- --ignored`. Compare `TARGETS` in [`ask.rs`](../components/tor/src/ask.rs) with
  `extensions.torlauncher.bridgedb_targets` of the same Tor Browser.
- **A security update of Tor needs a Stainless release within days.** This is a lasting duty. If a Tor version is
  known to be unsafe, the profile says so.
- Tor runs in a sandbox: its own folder, outgoing TCP, and nothing else of yours. It looks up no names at this Mac.
- Its sockets are in a folder that only you can open, so other users of the Mac cannot use this Tor.

With your own Tor, you enter its SOCKS address, on this Mac only. A Tor elsewhere would see your traffic unprotected on the
way there. The state then shows less, because Stainless does not control that Tor.

The helper makes sure that the address is a Tor before it uses it: it asks for the lookup of a fixed address, which only Tor
answers. A server that is not Tor, or takes no labels, gets no request. The check is repeated only when Tor was gone, because
Tor writes a warning about it into its log. Someone else's program at that address could still pretend to be Tor.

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
| Extensions | None |
| Links to other apps (`mailto:`, `zoommtg:`) | Asked each time, with a warning that the other app does not use Tor |
| Downloads | Asked each time, and through Tor. The question says that the file stays on this Mac and that opening it can contact the internet directly. Nothing opens by itself |
| A policy or an extension sets another proxy | The profile does not load pages and says why |
| VPN and own proxy | Not available in a Relay profile |

The network layer closes itself in every process of a Relay profile, so the rows above do not depend on each feature
behaving. In such a process:

- a TCP connection opens only to the helper's port on this Mac, and to nothing while there is no helper,
- UDP does not open at all, which ends HTTP/3, WebTransport, WebRTC and lookups of names in the local network,
- the lookup of names at macOS fails,
- all requests share one route, which only the browser sets. A page, a policy or an extension cannot give it another proxy,
- without a separation of connections by website, the profile stays without a network,
- the helper gets a random label for each website. The label does not say which one, and it changes at each start.

What macOS connects on behalf of the browser does not pass there. Such features are off in a Relay profile: the search for
devices in the local network, signing in through macOS or Kerberos, and background downloads of components.

Saving a whole page, a PDF or through the File System Access API is blocked, because these have no question of their own. A proxy
from a policy leaves the profile without a network.

**What still connects directly:** the request for [bridges](#bridges), only after a click, and updates of Stainless and the lists
of dangerous sites. The last two belong to no profile and
carry nothing about it. They show that this address uses Stainless, not what a Relay profile does.

## With other features

| Feature | In a Relay profile |
| --- | --- |
| Vault | Not available. Filling a password says who you are |
| Extensions | Not available. Each one can make you recognizable and is one more way out |
| Sync | Off. The sync server would link both sides |
| Default search | DuckDuckGo's onion address, for everyone. No other address is tried if it fails |
| Local AI | What runs inside Stainless works. Another AI program on this Mac cannot be reached, because no other program can. Cloud AI does not exist in Stainless. If it comes, it is off here |
| Agents and developer interception | Refused |
| [Firewall](firewall.md) | No own rules, because a site can notice them |
| Settings | Only the level, bridges and an own Tor. They are the same each time it opens. Scripts on single sites count until it closes |
| Audit log | Nothing, as for Guest and Incognito: a record would show when you browse |

## What you see

- **A color and a sign** in every window of the profile, which other profiles cannot have.
- **The state**: starting with percent, connected, no connection, or Tor out of date. A page that fails says that Tor is the
  reason, with **Try again**. It never offers to open the page without Tor.
- **New circuit for this site**, which reloads the page. It also ends what other tabs are loading at that moment.
- **New identity**, which closes everything, starts a new empty profile and uses new circuits.
- **A warning before you sign in**, once each time the mode is open: the site then knows who you are.
- `.onion` in another profile: a page that says that only a Relay profile opens it. No name lookup happens.

**The name.** The Tor Project's [trademark rules](https://www.torproject.org/about/trademark/) do not allow "Tor" in the name of a
product without permission, but allow a true description. Its onion logo needs permission too. So the mode is
called "Relay profile", described as "uses the Tor network", with a notice that the project has no part in Stainless.

## Bridges

Where Tor is blocked, a bridge is a way in that is not public. Three steps:

1. Paste a bridge that you were given (done): plain, obfs4, WebTunnel or Snowflake.
2. Pick a kind that comes with Tor (done): obfs4 or Snowflake. Tor comes with no WebTunnel bridges.
3. Ask the Tor Project's service for a bridge that works in your country (done). It has no published rules for other apps, and
   nobody has asked the Tor Project yet. The maintainer chose to build it before that.

Whoever runs a bridge sees your address and that you use Tor, not the sites. The page says this before one is used. Bridges are secrets:
encrypted on disk, never in logs, exports or sync.

- The Tor Project's `lyrebird` hides what Tor sends. It is in the Tor Expert Bundle too, and runs in the sandbox of Tor, which opens
  only as far as the chosen bridges need: starting that program, then name lookups for WebTunnel, then UDP for Snowflake.
- The helper checks the form of each bridge, because they become lines in the configuration of Tor. Tor gets them through its
  standard input, not as arguments, which other programs could read. Its log is off, because errors name bridges.
- Tor writes its bridges into its data folder. With bridges, that folder is on the RAM disk of the profile.
- For the request, the helper starts `lyrebird` alone in a sandbox of its own: outgoing TCP and name lookups. Tor does not run then.
  The helper speaks TLS with `bridges.torproject.org` through it, so `lyrebird` and the content network in front see no content.
  It trusts a fixed list of certificate authorities, not the Keychain, where someone may have added one. The browser process
  opens no connection.
- The [service](https://gitlab.torproject.org/tpo/anti-censorship/rdsys/-/blob/main/doc/moat.md) gets the country, if the user
  chose one, and the kinds that Stainless knows. Nothing says that it is Stainless, but the form of the connection can show it.
- The page gets the kind and the number of the suggestions, not the bridges.
- The browser encrypts them with its key in the Keychain. If that fails, Tor does not start.

## Compared with the issue

The issue asks for two modes: a convenient one, and a hardened one that hides identity. The review chose one mode that does both.
What the hardened one was meant to have is in this design, and so are its limits. Exceptions exist
only for scripts in Safest. Several search engines with onion addresses, removing hidden data from downloads, and opening from a workspace stay open.

**The mark "experimental" stays until**

1. it has been in previews for some months without a leak, and
2. someone from outside with experience in this field has reviewed it. Nobody is named yet.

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
| Two Macs with different screens, fonts, languages, time zones and macOS versions | A test page that collects every value in [the table](#the-same-for-everyone) gets the same from both |
| The same profile opened twice | The test page cannot tell that it is the same |
| Closed or killed | No file with a visited name is left. After a kill, the next start removes the RAM disk |
| `.onion` in an ordinary profile | No lookup |
| Files | No visited name in logs, the audit log, crash reports or other profiles |

One more check needs the real Tor network and a person: start, open a site and an onion site, change the circuit, use a bridge.
Comparing packets on a separate Mac comes before the "experimental" mark can go.

## Order of work

Each step is a change of its own and useful or harmless alone.

1. **`.onion` outside Tor** is refused before any lookup.
2. **Helper** (done) with your own Tor, circuit labels and the stand-in for tests: [`components/tor`](../components/tor).
3. **Closed profile** (done): its own process, with every row of [no way around it](#no-way-around-it) closed.
4. **The same for everyone** (done): every row of [the table](#the-same-for-everyone) with its test.
5. **Tor in the app** (done): pin, signature check, sandbox, SBOM, state.
6. **Opening it** (done): the menu entry, the sign, the notice, new circuit, new identity. Marked as experimental.
7. **Levels**, an own Tor and **bridges** (done). Asking the Tor Project for a bridge is open.

A part of step 3 or 4 that cannot be closed stops step 6. It is not released with a gap that is only written down.

## Decisions from the review

Made by the maintainer on 31 December 2026:

1. **One mode, and it hides who you are too**, not only the address. The proposal had left that for later.
2. **A profile that is always on Tor**, not a switch or a private window.
3. **The Tor Project's program ships in the app**, with a release within days of its security updates.
4. **The name is "Relay profile"**, described as "uses the Tor network".
5. **WebRTC is off.** Calls in the browser do not work there.
6. **No extensions** at first.
7. **No vault** at first.
8. **An outside review** comes before the experimental mark goes. Who does it is open.

Hiding who you are led to these choices: nothing is kept after closing, the same values for everyone, no own rules, and no use
before all parts are in.

## Sources

Read on 31 December 2026: the [Tor manual](https://gitlab.torproject.org/tpo/core/tor/-/raw/main/doc/man/tor.1.txt), the
[control protocol](https://spec.torproject.org/control-spec/commands.html),
[Tor Browser's protections](https://support.torproject.org/tor-browser/features/fingerprinting-protections/) and
[security levels](https://support.torproject.org/tor-browser/features/security-levels/), the
[bridge service](https://gitlab.torproject.org/tpo/anti-censorship/rdsys/-/raw/main/doc/moat.md), and leaks that Brave fixed in its own
Tor windows: [DNS lookups by the ad blocker](https://github.com/brave/brave-browser/issues/13527) and
[onion names in ordinary windows](https://github.com/brave/brave-browser/issues/14261).

Tor is a trademark of The Tor Project. Stainless is not affiliated with it, and the project does not endorse Stainless.
