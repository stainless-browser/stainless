# Clean search results

*In source, not in a preview yet.*

Results pages of Google, DuckDuckGo, Bing and Ecosia open without ads, AI answers and
suggestions, and a result opens without the search engine's tracking link. This is on for every
profile and needs no setup. Your searches still go straight from this Mac to the search engine you
chose. Stainless has no server in between.

It covers pages with web results only. Images, news, maps and the other pages of a search engine
stay as they are. [Stainless Search](search-aggregator.md) and your own SearXNG instance have
nothing to remove.

## See what was hidden

When something was hidden, an icon shows in the address bar. Click it for the list: what kind of
thing, how many, and the name of the rule that hid it. Then:

- **Show original page** brings everything back at once, without a new search. Click the icon again
  for the clean page.
- **Allow ads and trackers on this site for 30 days** turns cleaning off for that search engine,
  together with [ad blocking](ad-tracker-blocking.md#when-a-site-does-not-work).

**Settings > Search engine > Clean search results** turns it off for the whole profile.

## Rules

| Rule | What it hides |
| --- | --- |
| `google-ads` | Ads above, below and beside the results, and product ads |
| `google-ai-overview` | The AI Overview |
| `google-people-also-ask` | People also ask |
| `duckduckgo-ads` | Ads and product ads |
| `duckduckgo-search-assist` | The Search Assist answer |
| `duckduckgo-duck-ai` | Links to Duck.ai |
| `duckduckgo-promotions` | Requests for feedback and offers to install something |
| `bing-ads` | Ads |
| `bing-copilot-answer` | The Copilot answer |
| `bing-copilot-links` | Links to Copilot and AI Mode |
| `bing-related` | Related searches and questions |
| `ecosia-ads` | Ads and product ads |
| `ecosia-ai-search` | Links to Ecosia's AI search |

The rules are part of the signed app and change only with an update of Stainless. The source is
`clean_rules.cc` in [this patch](../chromium/patches/0160-clean-search-results.patch). Many selectors come from
[EasyList](https://easylist.to/) and its list against AI suggestions.

Google's AI Overview has no lasting name in the page. Stainless finds it by its heading in English,
German, Spanish, Portuguese and Japanese, and in Italian, where the heading is English. It may show
for a moment before it goes away. In other languages it stays.

Your own [blocking rules](ad-tracker-blocking.md) can hide more, for example
`www.bing.com##.b_logo`.

## When a page changes

Search engines change their pages without notice. A few seconds after a page loads, Stainless looks
for the list of results. If it is not there, or if no result is left to see, the whole page comes
back as it was sent, ads included, and the icon says **Search page not cleaned**. A page that asks
you to prove that you are human looks like this too.

A rule can also stop matching while the page is still recognized. Then the part shows again and is
missing from the list.

## Tracking links

Google, DuckDuckGo and Bing can send a click through an address of their own, which records it and
then forwards you. Stainless reads the real address from that link and opens it directly. It works
for links that carry the address, only on the search engine's own pages. The destination still sees
which search engine you came from, as usual.

Websites can also ask the browser to report a click in the background (`<a ping>`). Stainless no
longer does this on any site.

Scripts of a search engine can still record what you click while its page is open.

## Limits

- Hiding is not blocking: the search engine still builds the ads and answers, and knows that it sent
  them.
- The rules were checked on a real Bing page on 2026-12-31, which had no ads and no Copilot answer.
  Google, DuckDuckGo and Ecosia asked the test browser to prove that it was human, so their rules
  were checked only on synthetic pages.
- You cannot write or change these rules yourself yet, or turn off a single one.

## What the providers say

Read on 2026-12-31. This is a summary, not legal advice.

| Provider | Terms |
| --- | --- |
| Google | [Terms](https://policies.google.com/terms), in effect since 2026-07-30: no interfering with or disrupting the service, no getting around protective measures, no automated access against `robots.txt`. Nothing about hiding parts of a page. |
| DuckDuckGo | [Terms](https://duckduckgo.com/terms), updated 2025-01-07: nothing about it. The page on [URL parameters](https://duckduckgo.com/duckduckgo-help-pages/settings/params/) asks apps not to remove its ads or branding through those parameters. Stainless does not change the address. DuckDuckGo has its own [search without AI](https://duckduckgo.com/duckduckgo-help-pages/ai-features/about-noaiduckduckgocom). |
| Microsoft (Bing) | [Services agreement](https://www.microsoft.com/en-us/servicesagreement), in effect since 2026-09-30: no getting around restrictions on access, no scraping. We found nothing about hiding ads. |
| Ecosia | The [terms](https://www.ecosia.org/terms-of-service) could not be read by our tool. |

Stainless sends no searches of its own, stores no results and collects nothing from these pages, so
there is no rate limit to keep. Name and logo of the search engine stay on the page. Ads pay for these
search engines. If you want to support yours, allow its ads.

## Tests

- `stainless_privacy_unittests --gtest_filter='StainlessCleanRules*'`: which pages have rules, unique
  rule names, the report and the links.
- The headless smoke opens synthetic results pages: ads, a suggestion and a late AI answer are hidden,
  a result opens without its tracking link or a ping, other pages and unknown layouts stay whole, and
  the setting turns it off.
- `StainlessCleanSearchBrowserTest` covers the icon, the list, **Show original page** and the
  exception for a site. It opens windows, so it compiles but was not run.
