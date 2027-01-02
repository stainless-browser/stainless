# Watch YouTube in yt-tv

yt-tv is a program that you run yourself, to watch YouTube without its website. Stainless can open videos in it.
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

On the [new tab page](new-tab-dashboard.md#your-own-sites), **Customize > Quick searches > YouTube > Change** offers
yt-tv as a place to search.

## What is sent

Before it opens anything, Stainless asks the address whether yt-tv is there, without cookies and without saying what
you are about to watch. If another program answers, or nothing does, the settings open and say so, and the other
program learns nothing. After that the page opens like any other, and yt-tv keeps its own history.

It is not offered in Incognito, Guest and [Relay](relay-profile.md) windows. The choice belongs to one profile and is
not synced.
