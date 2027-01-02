# Your own VPN

*From preview.19, experimental: tried only with a WireGuard server of our own, not with a provider yet. Check that websites see
the address of the VPN before you rely on it.*

A profile can send everything through a VPN that you already have, from a provider or on your own server. Stainless has no VPN
of its own, sells none and recommends none. It needs no administrator rights and changes nothing in macOS.

## Set it up

1. Get a WireGuard configuration file for this Mac from your provider or server. It ends with `.conf`. Use a separate one for
   each device.
2. Open `stainless://vpn`, or **Settings > Proxy and VPN > VPN for this profile**.
3. Choose the file and **Add**. Stainless checks it and stores a copy, encrypted.
4. **Turn on**.

The file contains a key: whoever has it can use your VPN. Stainless does not change or delete it.

## Where to get the file

Use a provider that you already have, or [your own server](vpn-server.md). Stainless recommends none and earns nothing from
any. These offer WireGuard files, according to their own pages on 30 December 2026. Nobody has tried them with Stainless yet:

| Provider | Where |
| --- | --- |
| AirVPN | [Config Generator](https://airvpn.org/macos/wireguard/appstore/), after signing in |
| IVPN | [Account area](https://www.ivpn.net/knowledgebase/general/do-you-offer-openvpn-wireguard-config-files/). Unpack the archive |
| Mullvad | [WireGuard configuration generator](https://mullvad.net/en/help/wireguard-macos-app), after signing in |
| NordVPN | [Set up NordVPN manually](https://support.nordvpn.com/hc/en-us/articles/51499280685457-How-to-set-up-a-manual-NordVPN-connection-on-macOS-using-WireGuard) in your account. Choose WireGuard |
| Proton VPN | [Downloads, WireGuard configuration](https://protonvpn.com/support/wireguard-configurations), after signing in |
| Surfshark | [VPN, Manual Setup](https://support.surfshark.com/hc/en-us/articles/6589668178706-How-to-set-up-a-manual-WireGuard-connection-on-macOS), Desktop or mobile, WireGuard |
| Windscribe | [Config Generator](https://windscribe.com/knowledge-base/articles/where-do-i-access-my-wireguard-configs), only on paid plans |

Another provider works too if it gives out a WireGuard file for other apps. One that only has its own app does not.

## While it is on

| | |
| --- | --- |
| What uses it | Pages, extensions and Incognito windows of this profile, and the lookup of names |
| What does not | Other profiles, Guest windows, other programs, updates and the lists of dangerous sites |
| If it fails | Pages do not load until it is back, and say *Your VPN is not ready* or that there is no answer. They never go around it |
| When you turn it on or off | What is loading ends, so that nothing stays on the old way. Reload the page |
| After a restart | It is still on |
| This Mac (`localhost`) | Reached directly, so a local SearXNG keeps working |
| Printers and other devices in your network | Not reached |
| Voice and video calls | No UDP, so some do not work |
| The profile's [proxy](proxy-dns.md) | Not used, but kept for later. An extension cannot replace the VPN either |
| A proxy from a policy | Wins. The VPN then cannot be turned on |

A key in the toolbar shows that the VPN is on, with *VPN connecting* or *VPN failed* next to it when pages have to wait. It
opens the page, which says more:

| State | Meaning |
| --- | --- |
| Connecting | The server has not answered yet |
| Connected | The server answered in the last three minutes, and nothing sent has waited 15 seconds for an answer |
| The server does not answer | The connection is down, or the server does not know the key any more |
| The server was not found | The name of the server in the file has no address |
| The VPN program ended | Stainless starts it again, after one second at first and one minute at most |
| Stainless cannot read its copy | Add the file again, for example after a change of the Keychain |

## What a VPN does not do

- Whoever runs the server sees which sites you contact.
- Sites still know you by sign-ins, cookies and your browser. A VPN does not make you anonymous.
- A server at home shows sites your home address.

## Files

The usual WireGuard format with one server. All traffic has to go through it (`AllowedIPs` with `0.0.0.0/0`), and it needs a
`DNS` server. Without an IPv6 address in the file, sites are contacted over IPv4 only. Commands in the file (`PostUp` and
others) are never run. What exactly is read is in [the design](vpn-design.md#the-configuration).

The file and whether the VPN is on are never synced. The [audit log](audit-log.md) records `on`, `off` and `removed`, never
the server.

How it works and what it protects against is in [the design](vpn-design.md). What nobody has tried yet is in
[the status](status.md#tests-not-run).
