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
- **Relay settings** opens `stainless://relay`, with the security level and the connection.

## Security levels

| Level | What changes |
| --- | --- |
| Standard | Nothing. Websites work as described below |
| Safer | No scripts on pages without HTTPS, except onion addresses. Other scripts run slower, because the fast compiler is off, and WebAssembly is missing. Sound and video load only when you start them |
| Safest | No scripts at all, and sound and video as above. Many websites do not work |

**Websites can tell which level you use.** Most people use Standard, so it hides you best among others. The other levels leave
less to attack.

A level counts for the whole profile.

### Scripts on single sites

In Safest, you can allow scripts on one site and stay on Safest for all others. Open the site and choose **Allow scripts on this
site** in the menu of the **Relay** button, or enter the site in the Relay settings. The same places take it back.

**Each exception makes you easier to recognize**, because few people have the same ones. It also lets that site attack the browser in
more ways. Scripts that its pages load from other sites run too. In the pages of other sites, nothing changes.

- It works only for sites with HTTPS and for onion addresses. Otherwise a network on the way could add its own scripts.
- It counts for the site with all its subdomains. Scripts still run without the fast compiler and without WebAssembly.
- Exceptions are only in memory. They end when you close the profile or choose **New identity**.

In Safer, the page in the address bar decides. An onion page without HTTPS can still load scripts from other sites without HTTPS.

## Bridges

Without a bridge, your network can see that you use Tor, and some networks block it. A bridge is another way in. Choose one in the
Relay settings:

| Choice | What it is |
| --- | --- |
| Public bridges (obfs4) | Come with Tor and make it look like random data. Their addresses are public, so some networks block them |
| Snowflake | Goes through the browsers of volunteers and looks like a video call. Slower, but hard to block |
| Bridges from the Tor Project | Stainless asks for ones that should work in your country, as Tor Browser does. Many of them are not public |
| Bridges that I was given | obfs4, WebTunnel, Snowflake or plain ones, one in each line, for example from [bridges.torproject.org](https://bridges.torproject.org/). Nobody else should get them, or they are blocked too |

**Whoever runs the bridge sees your address and that you use Tor**, but not which websites you visit. A bridge makes Tor harder to
notice, not impossible.

### Ask the Tor Project

Choose **Bridges from the Tor Project**, then **Ask for bridges**. Pick one of the suggestions and save. The first one should work best.

- The request does not go through Tor, because Tor may be blocked. To your network it looks like a visit to a large website: it goes
  through the content network CDN77, as in Tor Browser.
- The Tor Project sees your address and uses it to find your country. If you choose the country yourself, it still sees the address.
- CDN77 sees your address too, but not what you ask.
- Nothing is sent before you click the button.

The Tor Project has not said whether other browsers may use this service. If it stops answering, use another choice.

### What is saved

Bridges that you enter or ask for are encrypted on your Mac, and the page shows only how many there are. If they cannot be read, nothing
connects: Tor without them would show your network what you wanted to hide. Erasing the browser's item in the macOS Keychain has
this effect. Enter the bridges again then.

With a bridge, Tor's own folder is on the RAM disk too, because Tor writes its bridges there. So each start takes longer.

## Your own Tor

Stainless has the Tor Project's program in it. If Tor already runs on your Mac, choose **My own Tor on this Mac** in the Relay
settings and enter its SOCKS port: usually 9050, or 9150 for the one in Tor Browser.

Stainless still keeps websites on separate circuits and refuses a program that is not Tor. But it cannot tell whether that Tor is
up to date, and the button shows no percent while it starts. Keeping it running and safe is up to you. Only a Tor on the same Mac works.

## Changing the settings

Saving closes all Relay windows, erases the profile and opens an empty one. If the saved settings cannot be read, no page loads and
scripts are off, until you save them again on `stainless://relay`.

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

The profile is on a RAM disk, like [Guest](profile-isolation.md#memory-only-guest). Closing its last window erases it. Three things
stay: files that you saved, the Relay settings in `settings.json`, and, without a bridge, Tor's own folder next to it at `~/Library/Application Support/Stainless Profiles/relay/tor`. It has Tor's
choice of its first computer and a list of the network, but no sites. It does show that you used a Relay profile, and roughly when.
Without a Relay profile open, you can delete it. Tor then chooses anew, which is less safe if done often.
