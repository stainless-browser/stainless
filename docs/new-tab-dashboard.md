# New tab dashboard

*From preview.17.* An optional dashboard on new tabs, part of
[#8](https://github.com/stainless-browser/stainless/issues/8).

Turn it on in **Settings > Appearance > Show a dashboard on new tabs**. It is off by default and set
per profile. **Turn off dashboard** on the page switches it off again.

## What it shows

| Section | Content |
| --- | --- |
| Shortcuts | The sites you visit most, as on Chromium's own new tab page |
| Recently closed | Up to 8 pages from closed tabs and windows, each once |
| Bookmarks | The first 8 bookmarks in the bookmarks bar, without folders |
| Downloads | The names and state of the 5 latest downloads. The heading opens the downloads page |
| Privacy | Whether ad blocking, warnings about dangerous and unencrypted sites, and secure DNS are on. The heading opens the settings |
| This window | How many tabs are open and how many are [asleep](resource-overview.md#automatic-tab-sleep), with a button for the [resource overview](resource-overview.md) |

A section with nothing to show is hidden. Links open the page again; to get a closed tab back with its
history, use **History > Reopen Closed Tab**. The page updates when a tab is closed and when you return
to it.

## Privacy

The page is part of the browser. It is put together on this Mac from what the browser already has, and
its content is not saved or sent anywhere. Following a link loads that site, as usual.

Without the dashboard, a new tab opens the page that your search engine supplies, if it has one. With
DuckDuckGo, the default, that is `https://duckduckgo.com/chrome_newtab`, so the engine sees a request for
each new tab. The dashboard replaces that page for every search engine.

Anyone who can see your screen can read the page. Incognito and Guest windows keep their own new tab page
and never show the dashboard. An extension that replaces the new tab page still does so.

## Limits

- Spaces, workspaces and agent runs are not on the page, because Stainless does not have them yet.
- Sections cannot be hidden or rearranged one by one.
- The setting is not part of [settings transfer](settings-transfer.md).

## Tests

`stainless_profile_unittests --gtest_filter='StainlessDashboard*'` covers the content of each section and
which page a new tab opens. The headless browser smoke turns the dashboard on in Settings, opens a new
tab, checks that it lists the privacy settings and loads nothing over the network, and turns it off with
the button.
