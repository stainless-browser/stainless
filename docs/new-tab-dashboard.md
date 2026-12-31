# New tab page

*From preview.20.* Stainless has its own page for new tabs: one search box for several kinds of sites, your
shortcuts, and little else. It is part of [#214](https://github.com/stainless-browser/stainless/issues/214)
and replaces the optional dashboard of earlier previews.

It is on by default, in new and existing profiles and with any search engine. A profile from before sees a note
about it until the user answers, with the way back.

## Quick searches

Type, choose where to search, and press Enter. Every new tab starts with **Web**. The line below the box says
which site gets the search before you send it.

| Choice | Where it goes |
| --- | --- |
| Web | Your search engine |
| Shopping | The shopping results of your search engine |
| Wikipedia | Wikipedia in the language of the browser, or English if there is none |
| YouTube | YouTube |
| Images | The image results of your search engine |
| Maps | Google Maps |
| News | The news results of your search engine |

Stainless knows the image and news results of DuckDuckGo, Google, Bing, Brave Search, Ecosia, Qwant and
Startpage, and the shopping results of DuckDuckGo, Google and Bing. For everything else it uses those of
DuckDuckGo. No address contains a code that earns anyone money.

Command-Enter opens the results in a new tab. With the keyboard, Tab goes from the choices to the box, and the
arrow keys change the choice.

## Customize

**Customize** at the bottom of the page shows, hides and reorders these sections. A new profile starts with
only the shortcuts. Someone who had the dashboard on keeps all of them.

| Section | Content |
| --- | --- |
| Shortcuts | The sites you visit most, always right below the search |
| Recently closed | Up to 8 pages from closed tabs and windows, each once |
| Bookmarks | The first 8 bookmarks in the bookmarks bar, without folders |
| Downloads | The names and state of the 5 latest downloads |
| Privacy | Whether ad blocking, warnings about dangerous and unencrypted sites, and secure DNS are on |
| This window | How many tabs are open and how many are [asleep](resource-overview.md#automatic-tab-sleep), with a button for the [resource overview](resource-overview.md) |

A section with nothing to show is hidden. Links open the page again; to get a closed tab back with its
history, use **History > Reopen Closed Tab**.

The page is dark by default. **Settings > Appearance > Look of Stainless pages** changes that together with the
[other pages of Stainless](internal-urls.md#look-of-the-pages).

## Back to the search engine's page

Choose **Customize > Use my search engine's page instead**, or turn off **Settings > Appearance > Use the
Stainless page for new tabs**. It takes effect with the next new tab and is kept per profile. New tabs then open
the page that your search engine supplies, or Chromium's plain page if it has none. With DuckDuckGo, the
default, that is `https://duckduckgo.com/chrome_newtab`, so the engine sees a request for each new tab.

Turning the page on again brings your sections back.

## Privacy

- Opening the page and typing in it contact nobody. Only the chosen site gets the words, and only when you
  search.
- The page is put together on this Mac from what the browser already has. Its content is not saved or sent
  anywhere. Site icons come from what the browser stored on earlier visits.
- Chromium connects to a shortcut's site when the pointer rests on it. This page does not.
- Google Maps is an ordinary website here. It is contacted only for a map search.

Anyone who can see your screen can read the page. Incognito and Guest windows keep their own new tab page, and
an extension that replaces the new tab page still does so.

## Limits

- The sites of the quick searches cannot be changed yet, and the choices cannot be hidden or reordered.
- The background cannot be changed yet. The page does not use the background of a Chromium theme.
- DuckDuckGo does not document the address of its shopping results. If it changes, DuckDuckGo shows an ordinary
  web search.
- The settings are not part of [settings transfer](settings-transfer.md).

## Tests

`stainless_profile_unittests --gtest_filter='StainlessNewTab*:StainlessQuickSearch*:StainlessDashboard*'` covers
where each search goes, the sections and their migration, and which page a new tab opens. The headless browser
smoke checks every default site, that opening and typing load nothing, sections and their order, a search with
special characters, a change of search engine, and turning the page off and on.
