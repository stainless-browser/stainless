# Relay profile

A Relay profile reaches the internet only through the Tor network. **It is experimental, in current source and in no
preview yet.** It hides your address, and makes you look like everyone else who uses this mode. That is still a small group. If
your safety depends on it, use [Tor Browser](https://www.torproject.org/download/).

The Tor Project has no part in Stainless and does not vouch for it. How it works, and what it can and cannot promise, is in the
[design](tor-design.md).

## Open it

In the menu bar, choose the Stainless icon, then **Managed Profiles**, then **Open Relay**. Read the notice and confirm.
Developers can use `./tools/stainless profiles relay APP [URL]`.

It is a browser of its own, next to your other windows. Its windows are violet and have a **Relay** button in the toolbar. Only
one Relay profile can be open at a time.

| The button says | Meaning |
| --- | --- |
| Relay 45% | Tor is starting. Pages wait for it |
| Relay | Connected to the Tor network |
| Relay failed | Tor does not work. No page loads, and nothing goes around it |
| Relay outdated | The Tor network advises against this version of Tor. Update Stainless |

A click on the button opens a menu:

- **New circuit for this site** loads the page again through other computers of the Tor network. It also ends what other tabs
  are loading at that moment.
- **New identity** closes all Relay windows, erases the profile and opens an empty one.

## What is different

- Pages see the same values for everyone, in US English and UTC. Some sites will show more checks, or refuse to open.
- WebGL, video calls, and pictures that a page draws and reads back do not work.
- Search uses DuckDuckGo's onion address. Addresses that end in `.onion` open only here.
- There are no extensions, saved passwords, vault or sync.
- Each download asks first. The file stays on your Mac, and an app that opens it does not use Tor. Saving a whole page or a PDF is not
  available.
- A link to another app asks each time, because that app does not use Tor.
- The first page with a password field shows a reminder: a site knows who you are once you sign in.

## What stays on your Mac

The profile is on a RAM disk, like [Guest](profile-isolation.md#memory-only-guest). Closing its last window erases it. Two things
stay: files that you saved, and Tor's own folder at `~/Library/Application Support/Stainless Profiles/relay/tor`. It has Tor's
choice of its first computer and a list of the network, but no sites. It does show that you used a Relay profile, and roughly when.
Without a Relay profile open, you can delete it. Tor then chooses anew, which is less safe if done often.
