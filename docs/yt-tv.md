# Watch YouTube in yt-tv

*From preview.21.* yt-tv is a program that you run yourself, to watch YouTube without its website. Stainless can open videos in it.
This is off until you turn it on, and Stainless contacts no yt-tv before that.

## Turn it on

1. Start yt-tv.
2. Open **Settings > yt-tv** and turn on **Open YouTube in yt-tv**.
3. Stainless checks the address and says which version answers.

The address is `http://127.0.0.1:21020` unless you change it. A yt-tv on another computer needs an `https` address,
for example from Tailscale Serve: what you watch must not cross a network in the clear.

## Open something

**Watch in yt-tv** is in these places:

- the menu of a link to YouTube, and of a YouTube page
- the three-dot menu, under **This page**, while the tab shows such a page
- the command palette (`Cmd+Shift+P`), and **View > Keyboard Shortcuts...** if you want a key for it

It opens a new tab and pauses what plays in the old one. Links that work are videos, Shorts, live streams, playlists,
channels (`/channel/...`) and searches, on YouTube, YouTube Music and `youtu.be`. Names such as `youtube.com/@name` do
not say which channel they mean, so they are not offered. From the command palette, any other page opens the start
page of yt-tv.

## Search

While yt-tv is on, searches for videos on YouTube show their results in yt-tv, which asks YouTube for them. This works
for what you start yourself: from the address bar, **YouTube** on the [new tab page](new-tab-dashboard.md#your-own-sites)
and bookmarks. It needs yt-tv 0.1.2, because older versions only search your own library.

To search on YouTube again, turn off **Settings > yt-tv > Search YouTube in yt-tv**. The rest of yt-tv stays on.

These stay on YouTube:

- searches in the search box of YouTube itself, and links to results on other websites
- YouTube Music
- results that you go back to or reload
- every search while yt-tv does not answer within two seconds, or is too old

With the switch off, **Customize > Quick searches > YouTube > Change** on the new tab page still offers yt-tv as a
place to search.

## What is sent

Before it opens anything, Stainless asks the address whether yt-tv is there, without cookies and without saying what
you are about to watch or search. If another program answers, or nothing does, that program learns nothing: the
settings open and say so, and a search goes to YouTube. After that the page opens like any other, and yt-tv keeps its own history.

It is not offered in Incognito, Guest and [Relay](relay-profile.md) windows. The choice belongs to one profile and is
not synced.
