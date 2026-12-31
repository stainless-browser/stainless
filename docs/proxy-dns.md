# Proxy and DNS

*From preview.17.* Older previews can only use the proxy of this Mac.

## Proxy

**Settings > System > Proxy for this profile** decides how the pages of a profile reach the internet:

| Choice | What happens |
| --- | --- |
| Same as this Mac (default) | The proxy in macOS **System Settings > Network**, if there is one |
| No proxy | Pages connect directly, also when this Mac has a proxy |
| HTTP, HTTPS or SOCKS5 proxy | Pages go through the proxy at the address and port you save |

Each profile has its own choice. Its Incognito windows use the same one.

With your own proxy:

- **If the proxy fails, pages fail.** Only the sites that skip the proxy still load.
- The proxy looks up the names of sites, so this Mac does not ask its DNS server for them.
- Voice and video calls in pages (WebRTC) cannot open direct UDP connections, which would show sites
  your real address. Some calls may stop working.
- **Sites that skip the proxy** takes names such as `*.example.com` and ranges such as
  `192.168.0.0/16`, separated by commas. This Mac connects to them directly and looks up their names.
- This Mac itself (`localhost`) and link-local addresses always skip the proxy.

An HTTP or HTTPS proxy that needs a name and password asks for them when you open a page. SOCKS5 with a
password is not supported. Connections that are already open when you change the setting are not cut.

An extension or a policy can set the proxy too. The setting is then locked.

While the profile's [own VPN](vpn.md) is on, it replaces the proxy.

### What does not use it

The setting covers the pages and extensions of the profile. The lists of dangerous sites are fetched
through the proxy of this Mac, and updates connect directly. A proxy hides your address from
sites, not from the owner of the proxy. It does not make you anonymous.

A change is recorded in the [audit log](audit-log.md) as `system`, `direct` or `own`, never with the
address of the proxy.

## DNS

**Settings > Privacy and security > Security > Use secure DNS** encrypts the lookups that this Mac does
itself. It applies to all profiles:

- **Off:** the DNS server of this Mac.
- **Your current provider:** the same provider, encrypted if Stainless knows that it supports it.
- **A provider you choose or type:** only that one, always encrypted. If it fails, pages fail.

Lookups that a proxy does are not affected.

## Onion addresses

Names that end in `.onion` exist only in the Tor network. Anyone else who is asked for one learns which address you
wanted. So Stainless opens none of them:

- No DNS server, proxy or VPN is asked for the name, also not for a link that a page wants to prepare. A page says that
  the address works only through Tor.
- In the address bar, `name.onion` counts as an address, not as words to search for. Search suggestions never include it.

This also holds if your own proxy is a Tor on this Mac. Until preview.19 that worked. Use Tor Browser
for such pages. [Stainless Search](search-aggregator.md#search-through-tor) can still reach a SearXNG instance at an onion
address through your own Tor. A profile that uses Tor for all pages is
[planned](https://github.com/stainless-browser/stainless/issues/14).

## Not there yet

Chains of proxies, a test of the proxy before you save it, DNS over TLS and oblivious
DNS (ODoH).
