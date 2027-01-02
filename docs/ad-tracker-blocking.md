# Ad and tracker blocking

*From preview.17.*

Stainless blocks requests to advertising and tracking services inside the browser engine, in
every profile, from the first page load. There is no extension to install, no list to
download and no "acceptable ads" program.

## What it blocks

The rules are [EasyList](https://easylist.to/) and [EasyPrivacy](https://easylist.to/), as
published by their authors. Scripts, images, frames, fetches, WebSockets and other requests
that match a rule are stopped before they leave this Mac.

The lists also name page elements that hold ads. Stainless hides them, so a page does not keep an
empty box where an ad was, and ads that a site serves itself disappear too. A hidden element is
still in the page: hiding saves no traffic and is not a privacy protection.

This first version has limits:

- **Pages themselves always open.** Rules that would block a whole page or a popup window
  are not used. [Threat lists](threat-protection.md) cover dangerous sites.
- **A few rules are left out.** The engine has no regular-expression matching, and no
  redirect or response-rewriting rules. In the pinned lists the converter rejects 622 of about 117,000
  network rules for unsupported options, three of them exceptions.
- **Some hiding rules are left out.** Hiding uses style sheets only. The converter leaves out about
  400 of 25,000 rules that need a script, such as those that look for a text, or that restyle a page
  instead of hiding a part of it. If the lists name a whole site as an exception for the general
  rules, only the rules written for that site apply to it.
- There are no scriptlets yet.

## What was blocked on a page

An icon in the address bar shows that something was blocked, with the number of blocked requests next to
it. It stops at 99+: point at the icon for the exact number. Click it for the list: each site that
the page tried to reach, with the number of blocked requests. The sites with the most requests come
first. After 200 sites, the rest are counted together as **Other sites**.

The list is a snapshot from when you opened it. It covers the page and its frames, exists only in
memory, and goes away with the page. Hidden elements are not in it. For the full address and the
matching rule of each request, open the console in the developer tools.

## When a site does not work

Click the same icon and choose
**Allow ads and trackers on this site for 30 days**, then reload. Nothing is blocked or hidden on
the site then. The same choice is in the
site information panel next to the address. After 30 days the site is filtered again.

**Settings > Privacy and security > Site settings > Additional content settings > Ads and
trackers** lists every exception, removes them, and turns blocking off for the whole profile.
You cannot add a site there. Choosing **Allow** for ads and trackers in one site's own settings page
adds an exception that does not expire.

## Regional lists

EasyList mostly covers English and international sites. **Settings > Privacy and security > Site
settings > Additional content settings > Ads and trackers > Regional lists** adds rules for sites
in one language:

| Switch | List | File |
| --- | --- | --- |
| Arabic | [Liste AR](https://github.com/easylist/listear) | `ar.txt` |
| Chinese | [EasyList China](https://github.com/easylist/easylistchina) | `zh.txt` |
| French | [Liste FR](https://github.com/easylist/listefr) | `fr.txt` |
| German | [EasyList Germany](https://github.com/easylist/easylistgermany) | `de.txt` |
| Italian | [EasyList Italy](https://github.com/easylist/easylistitaly) | `it.txt` |

All are off until you turn them on. The choice belongs to one profile, its Incognito windows use it
too, and it applies to pages that you open or reload. It is not in
[settings files](settings-transfer.md).

A list that is on works as if it were part of EasyList: an exception in one of them applies to the
rules of all, and [your own rules](#your-own-rules) win over them. It has the same limits.

## Your own rules

**Settings > Privacy and security > Site settings > Additional content settings > Ads and
trackers > Your rules** takes one rule per line, in the syntax of EasyList:

| Rule | Effect |
| --- | --- |
| `\|\|ads.example.com^` | Blocks requests to this site and its subdomains, in any page |
| `\|\|ads.example.com^$script,domain=news.example` | The same, only for scripts in pages of `news.example` |
| `@@\|\|cdn.example.com^` | Allows requests that a list blocks |
| `@@\|\|news.example^$document` | Turns blocking and hiding off on this site |
| `example.com##.banner` | Hides elements on this site. Without a site, it hides them everywhere |
| `example.com#@#.banner` | Shows elements that a rule with the same selector hides |
| `! A note` | Does nothing |

Your rules win over the built-in lists. They apply to pages that you open or reload after you
choose **Save rules**. A site that is allowed to show ads is not filtered by them either.

The page names each line that cannot be used, by its number. These are regular expressions,
rules for popup windows, options that the engine does not have, and hiding rules that need a
script. The other lines still apply. The limit is 256 KB, which is some thousands of rules.

The rules belong to one profile and are saved in it as plain text. Incognito windows of the profile
use them too. They are not in [settings files](settings-transfer.md).

## Which rule blocked a request

Open Developer Tools and look at the console. Each blocked request has a message with its
address and the rule that matched:

```text
Stainless blocked https://cdn.example/pagead/conversion.js: it matches the ad or tracker rule /pagead/conversion.js|$script
```

A blocked frame is listed too, without its rule.

Hidden elements are not in the console. Select one in **Elements**: the **Styles** pane shows the
rule that hides it as an injected or user style sheet with `display: none !important`.

## Privacy

- Matching happens on this Mac. No address is sent anywhere, and the lists are not downloaded
  by the browser.
- Chromium's own version of this feature remembers for a week which sites it filtered. Since
  Stainless filters every site, that would be a second browsing history, so it is not saved.
  Only exceptions you make are stored, in the profile.
- Blocking reduces tracking. It does not make you anonymous: sites can still see your IP
  address and use tracking that no rule covers.

## The rules and their updates

The unmodified lists are in [`chromium/filter-lists`](../chromium/filter-lists), with their
version, upstream revision and SHA-256 in `manifest.json`. The build checks the hashes,
compiles EasyList and EasyPrivacy into one index and puts it in the app. The hiding rules and the
regional lists are compiled into the browser itself. Both are covered by the
same [signed update](update-signing.md) as the browser and change only when the app is
updated. The browser checks the index against a checksum compiled into it. If the file is
missing or damaged, it logs an error and pages load without blocking.

To pin the newest lists, run this, review the diff and build:

```sh
./tools/stainless update-filter-lists
```

It reads the repositories in `manifest.json` on GitHub, and refuses truncated, renamed or older
lists. EasyList Italy is published in parts, which the command joins into one file. A regional list
has the time of its upstream commit as its version.

To add a regional list, add its entry to `manifest.json` and its language to `filter_lists.gni` in
the Chromium patches. Check its license first: many regional lists have another one.

## Tests

`stainless_privacy_unittests` ([how to build it](build-macos.md)) covers the lists, your own rules
and the hiding rules, and smoke checks them in the browser. After a change to the Chromium patches
in `components/subresource_filter`, also run Chromium's own filter tests. They open no windows:

```sh
autoninja -C out/Stainless components_unittests
out/Stainless/components_unittests --gtest_filter='*SubresourceFilter*:*Ruleset*:*UrlPatternIndex*'
```

The contents of the address bar's bubble are checked by `stainless_profile_unittests`, built the same
way. It holds the tests from Chromium's `unit_tests` that cover code Stainless changes; `unit_tests`
itself does not compile with the patches.

Patch [`0062`](../chromium/patches/0062-filter-test-expectations.patch) changes the ones that
expected Chromium's behavior: filtering only listed sites, and saving which sites were filtered.

## License

EasyList and EasyPrivacy are by [The EasyList authors](https://easylist.to/), under
GPL-3.0-or-later or CC BY-SA 3.0-or-later. Stainless uses them, and offers the compiled rules,
under [CC BY-SA 3.0](../chromium/filter-lists/LICENSE.txt). The regional lists have the same
license; the file names their authors. The text is in the app beside the
index, and all lists are in the [SBOMs](sbom.md). The Apache-2.0 license of Stainless does not
cover them.
