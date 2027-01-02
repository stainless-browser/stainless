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

### Your own sites

**Customize > Quick searches** shows, hides and reorders the choices. At least one stays. **Change** next to
Shopping, Wikipedia, YouTube, Images, Maps or News picks other sites. Web follows the search engine in Settings.

- Pick from a short list, or add any site: search on it, copy the address, and put `%s` in place of your words, as
  in `https://shop.example/find?q=%s`.
- A site without a search of its own, such as a newspaper, needs only its address. Your search engine then
  searches it with `site:news.example`.
- With several sites, the first one you chose is used on Enter and the others are buttons below the box. A search
  never opens more than one site.
- With none chosen, the default in the table is used again.
- YouTube also offers your [yt-tv](yt-tv.md) once that is on. Searches on YouTube go there anyway, unless you
  [turn that off](yt-tv.md#search).

The lists of shops and newspapers follow the country of the Mac's time zone. Nothing in them is chosen in
advance and nobody pays to be there.

## Customize

**Customize** at the bottom of the page shows, hides and reorders these sections. A new profile starts with
only the shortcuts. Someone who had the dashboard on keeps all of them.

| Section | Content |
| --- | --- |
| Shortcuts | [Sites you add](#your-own-shortcuts) and the sites you visit most, always right below the search |
| Recently closed | Up to 8 pages from closed tabs and windows, each once |
| Bookmarks | The first 8 bookmarks in the bookmarks bar, without folders |
| Downloads | The names and state of the 5 latest downloads |
| Privacy | Whether ad blocking, warnings about dangerous and unencrypted sites, and secure DNS are on |
| This window | How many tabs are open and how many are [asleep](resource-overview.md#automatic-tab-sleep), the memory and CPU of their processes, and which other tab uses the most memory. **Resources** opens the [full list](resource-overview.md). It is measured only while you look at the page |
| Spaces | Your [spaces](spaces.md), open and closed. Press one to go to it, or to open it again |

A section with nothing to show is hidden. Links open the page again; to get a closed tab back with its
history, use **History > Reopen Closed Tab**. The names of spaces are visible to anyone who sees the screen.

## Your own shortcuts

**Add shortcut** next to the sites keeps a site handy, with a name you choose. Your sites come first, and the
sites you visit most fill the remaining places.

- The menu on a site edits or removes it. Drag a site to move it. Editing or moving a site that you only
  visited keeps it as one of yours.
- A removed site does not come back by itself. **Undo** is offered right after removing it, and **Restore
  default shortcuts** brings back all visited sites and removes the ones you added.
- There is room for 10 sites.
- The names and addresses that you add are kept in the profile's `Preferences` file. Unlike the history, that
  file is not encrypted beyond what macOS does for the disk.

## Background

**Customize > Background** has four colors: Teal, Graphite, Ember and Violet. **Choose picture** uses a picture
from this Mac instead.

- Stainless keeps its own copy, at most 2880 pixels wide or high, as `Stainless New Tab Picture.jpg` in the
  profile. The copy has no hidden data, such as the place where a photo was taken. **Remove picture** deletes it.
  Choosing a color keeps it for later.
- The page darkens the picture, or lightens it in the light look, only as much as text needs to stay readable.
- The picture is opened in the page's sandbox, not in the browser itself.
- It is not encrypted beyond what macOS does for the disk.

The page is dark by default. **Look of Stainless pages** in Customize or in Settings > Appearance changes that
together with the [other pages of Stainless](internal-urls.md#look-of-the-pages).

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

- Shops can change their search address. If one stops working, add the new address yourself.
- The page does not use the background of a Chromium theme.
- DuckDuckGo does not document the address of its shopping results. If it changes, DuckDuckGo shows an ordinary
  web search.
- The settings are not part of [settings transfer](settings-transfer.md).

## Tests

`stainless_profile_unittests --gtest_filter='StainlessNewTab*:StainlessQuickSearch*:StainlessSearchChoices*:StainlessDashboard*'` covers
where each search goes, the sections and their migration, and which page a new tab opens. The headless browser
smoke checks every default site, that opening and typing load nothing, sections and their order, a search with
special characters, a change of search engine, the user's own sites and their order, a background
picture, and turning the page off and on.
