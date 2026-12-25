# Firewall

*Current source.* Not in an installed preview yet.

**Settings > System > Firewall** decides what a profile may connect to. You write one rule per line. The
first rule that matches decides, and without a match the connection is allowed.

```text
# Lines that start with # are notes
block ads.example.com
allow bank.example.com:443
block 192.168.0.0/16
block * from news.example.com
```

A rule is `allow` or `block`, then a destination, then an optional site:

| Destination | Matches |
| --- | --- |
| `example.com` | That name and every name below it |
| `203.0.113.7`, `192.168.0.0/16`, `[fd00::]/8` | An address or a range, also when a name leads to it |
| `*` | Everything |
| Any of these with `:443` | Only that port |

`from news.example.com` limits the rule to pages of that site, by the address in the address bar. What
the site embeds counts as the site.

To allow only what you list, end with `block *`.

**Try an address** tells you which line decides, before you save and without connecting. A site that you
open directly counts as its own site.

Each profile has its own rules, and its Incognito windows use them too. They apply to pages, downloads,
extensions and WebSockets as soon as you save. Connections that are already open are not cut: reload the
page. Blocked pages show `ERR_BLOCKED_BY_CLIENT`.

## What to know

- **Rules for addresses** are decided when the connection is made, because only then the address is known.
  The server sees that someone connected, but gets no request.
- **Behind a proxy** the address behind a name is not known here. Rules for addresses then match only
  addresses you type, not names.
- **Voice and video calls** (WebRTC) go straight to addresses. Every rule that blocks more than a name
  turns them off for the sites it applies to. `allow * from meet.example.com` above that rule keeps them
  for one site. For calls a site is known only as `example.com`, so write that instead.
- With any rule, Stainless no longer connects to servers ahead of time. Pages can open slightly slower.
- If the saved rules cannot be read, everything is blocked.
- Updates of Stainless, the lists of dangerous sites and the DNS lookups themselves are not covered.

The [audit log](audit-log.md) records how many rules apply when they change, never the rules. Stainless
does not record what the firewall blocked, because that would be a record of your browsing.

## Not there yet

Rules for a kind of request, a time of day, one extension, a space or a workspace, and a count of what
each rule blocked.
