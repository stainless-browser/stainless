# Your own VPN: design

*Design from 30 December 2026. All parts of the [order of work](#order-of-work) are in releases
from preview.19, as an experiment. How to use it is in [your own VPN](vpn.md).* It covers
[#212](https://github.com/stainless-browser/stainless/issues/212): a profile connects to a VPN that you already have,
from a provider or on your own server. Stainless provides, sells and recommends no VPN and runs no VPN servers.

## Design in short

| Topic | Choice |
| --- | --- |
| Kind of VPN | WireGuard, from the configuration file that providers and own servers give out |
| Scope | One profile and its Incognito windows. Not the rest of the Mac |
| Where it runs | A helper program inside the app, one per connected profile. No administrator rights and no change to macOS |
| How pages use it | Like the profile's [own proxy](proxy-dns.md): the helper is a proxy on this Mac that only the browser can use |
| If it drops | Pages fail until it is back. They never use a direct connection |
| Names | Looked up through the VPN, at the DNS server in the configuration |
| Default | Off. Importing a file does not turn it on |
| Keys | Encrypted on disk, given only to the helper, never logged |

## Why inside the browser

| Option | For | Against |
| --- | --- | --- |
| **A helper that the browser uses as a proxy** (chosen) | No administrator rights. Can differ per profile. Reuses what the proxy setting already ensures | Only for the browser. UDP from pages stays blocked |
| A VPN for the whole Mac | Covers all apps | Needs a Network Extension, an Apple entitlement and a Developer ID signature, which previews do not have. One VPN for all profiles |
| Leaving it to a VPN app | No work | Not per profile, and Stainless cannot tell whether it is on |

The second option can come later with [desktop packaging](https://github.com/stainless-browser/stainless/issues/25).

### Libraries

| Part | Choice | License | Why |
| --- | --- | --- | --- |
| WireGuard protocol | [BoringTun](https://github.com/cloudflare/boringtun) 0.7 | BSD-3-Clause | Rust, and works without a network device |
| TCP and UDP inside the tunnel | [smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14 | 0BSD | Rust, small, and works without a network device |

[GotaTun](https://github.com/mullvad/gotatun), Mullvad's continuation of BoringTun, is released more often. It is under
MPL-2.0, so changes to its files would have to be published. It is the fallback if BoringTun is no longer maintained.
wireproxy and wireguard-go would add Go to a build that has none. Licenses and versions were checked on 30 December 2026.
Both libraries go into the [SBOM](sbom.md).

## How it works

```mermaid
flowchart LR
  subgraph Mac["This Mac"]
    Pages["Pages and extensions of the profile"] --> Net["Network service: firewall, then proxy"]
    Net -->|"loopback, with a one-time password"| Helper["VPN helper"]
    Browser["Browser process"] -->|"configuration, through a pipe"| Helper
    Helper -->|"state"| Browser
  end
  Helper -->|"encrypted UDP"| Server["Your VPN server"]
  Server --> Sites
```

1. The browser starts the helper and writes the configuration to its standard input. Nothing secret is in its arguments,
   environment or files.
2. The helper listens on a random port of `127.0.0.1`, connects to the VPN server and reports its state.
3. The network service of the profile gets that port as its only proxy. The profile's [firewall](firewall.md) still decides
   first.
4. The helper looks up names through the tunnel and opens TCP connections inside it.

**The proxy has a password**, made new for each start, because any program on this Mac can reach a loopback port.
Chromium has no password for SOCKS5, so the helper is an HTTP proxy.

**If the helper ends,** another program could listen on its port. The browser therefore points the profile at an address
that refuses everything as soon as the helper is gone, and gives a new helper a new port. In the moment between, a program
already running on this Mac could take a connection. HTTPS still protects what is in it.

## No way around it

| Way out | What closes it |
| --- | --- |
| VPN off, starting or failed | The proxy setting stays while the VPN is turned on, also after a restart of the browser. Pages wait or fail |
| Connections from before | All connections of the profile are closed when the VPN is turned on |
| DNS | Pages behind a proxy do not look up names on this Mac. A configuration without a DNS server is refused |
| IPv6 | Goes through the tunnel if the configuration has an IPv6 address. Otherwise sites are contacted over IPv4 only |
| WebRTC and HTTP/3 | No UDP outside the proxy, as with the own proxy today. Some calls may not work |
| Part of the internet left out | `AllowedIPs` has to contain `0.0.0.0/0`. Other files are refused, because pages outside the range would fail without a reason that the user can see |

Three things still connect directly:

- **This Mac itself** (`localhost`), so a local SearXNG keeps working. Other devices in your network are not reached while the
  VPN is on.
- **The name of the VPN server**, if the file has a name instead of an address. This Mac looks it up as usual.
- **What does not belong to a profile**: updates and the lists of dangerous sites. The own proxy leaves them out too.

## With other features

| Feature | Rule |
| --- | --- |
| Own proxy | Either the proxy or the VPN. Turning on the VPN keeps the proxy setting for later, but does not use it |
| Proxy from a policy or an extension | A policy wins, and the VPN then says that it cannot be turned on. An extension cannot replace the VPN |
| Firewall | Unchanged. It sees the name of the site before the proxy does |
| Stainless Search | Uses the VPN like pages. A SearXNG on this Mac contacts search engines without it, and its page says so |
| [Search through Tor](https://github.com/stainless-browser/stainless/issues/211) | Goes to Tor, not into the VPN |
| Hardened Onion windows | Never use the VPN |
| Sync and settings transfer | The configuration and whether it is on never leave this Mac |
| Audit log | Records that the VPN was set up, turned on, turned off or removed. Never the server, the keys or the file name |

## The configuration

The file is the usual WireGuard format. Stainless reads:

- `[Interface]`: `PrivateKey`, `Address`, `DNS`, `MTU`
- `[Peer]`: `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive`

Rules:

- One peer. Files with several are refused at first.
- `PreUp`, `PostUp`, `PreDown` and `PostDown` hold commands. **They are never run**, and the page says that they were left
  out.
- `Table`, `FwMark`, `ListenPort` and `SaveConfig` do not apply and are ignored.
- Anything else that is unknown or unreadable is refused with the line number, never with the line itself.
- `PersistentKeepalive` is 25 seconds if the file has none or turns it off. The tunnel sits behind your router, and
  without it the server could not answer after a pause.
- At most two DNS servers are used. Names in `DNS` are search domains and are ignored.
- At most 64 KiB. The file is not changed or deleted. The page reminds you that it contains a key.

Stainless stores it encrypted in the profile, with the same key in the macOS Keychain as cookies. A program that runs as you
and may use that key can read it. It is not in the vault, because the VPN has to start before you unlock anything.

## What you see

- **The page `stainless://vpn`**, with the look of the other Stainless pages: import, turn on and off, replace, remove, the
  state, and the last reason for a failure.
- **A sign in the toolbar** of the profile's windows while the VPN is turned on: connecting, on or failed. It opens the page.
- **On** means that the server answered a handshake in the last three minutes, not only that the helper runs. Once something
  sent has waited 15 seconds without any answer, it is not On any more.
  The tunnel asks for one every two minutes, also when no page is open.
- Without a configuration, the page says that you need a VPN of your own, and links to neutral instructions.

The page also says what a VPN does not do:

- A provider sees which sites you contact, so you have to trust it.
- A server at home shows sites your home address. A rented one has an address that only you use.
- Sites still know you by sign-ins, cookies and the browser itself. This is not anonymity.

## Risks

| Risk | What we do |
| --- | --- |
| A bad file attacks the parser | It is read in the helper, in Rust, with a size limit and fuzz tests. The browser gets back only what it needs to show |
| A bad server or site attacks the network code | The helper runs in a macOS sandbox: UDP out, connections from this Mac in, no TCP out, no files and no other programs |
| Keys end up in logs or crash reports | The types that hold them cannot be printed and are wiped after use. A test searches all output for a known key |
| Another program uses the VPN | It would need the one-time password |
| Another program runs as you | Not covered. It can read the browser's memory anyway |

## Tests

Automated, with a WireGuard server that the test itself runs on this Mac. No provider is contacted:

- connecting, a wrong key, a server that does not answer, and a connection that drops and returns
- pages fail while it is down, and no request, lookup or UDP packet goes around it
- names are looked up at the server in the file; IPv6 with and without an address
- two profiles with different settings at the same time
- the parser with broken files, and that keys are not in any output

Not automated: real providers, which need an account, a change of network and sleep. They stay listed in
[the status](status.md) until a person has tried them.

## Order of work

1. **Tunnel** (done): the parser, the tunnel and the proxy as a Rust component with its tests, in
   [`components/vpn`](../components/vpn).
2. **Helper** (done): the program `stainless-vpn` in the app, its sandbox and its place in signing, the license notices
   and the SBOM.
3. **Profile** (done): storage, starting and stopping, the proxy rules and the page. From here it can be used.
4. **Toolbar sign** (done), and what Stainless Search says about it.
5. **Instructions** (done): where providers offer the file, and a Docker Compose setup for an own server.

The tests with two real providers and in real windows have not happened. The maintainer decided on 30 December 2026 to release
it from preview.19 anyway, marked as experimental on its page and in the release notes. It keeps that mark until they pass.

## Limits of the proxy

- A request without encryption (`http://`) gets a connection of its own. Uploads of unknown length are refused for such
  requests.
- Names are looked up again for each connection, and only over UDP.
- If a name has both kinds of address, IPv4 is used.

## Left out for now

A list of providers in the app, signing in to a provider, choosing a server by country, chains of VPN and proxy, OpenVPN and
IKEv2, UDP from pages, a VPN for single sites, and sharing the VPN with programs outside the browser.
