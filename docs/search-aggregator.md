# Stainless Search

*From preview.12, experimental.*

Stainless Search is an optional search page built into the browser. It sends the query you
submit to the sources you turned on, straight from your Mac, and shows one merged list with
every result attributed to the sources that returned it. There is no Stainless server, no
account, no search profile and no AI in the path. Tracking issue:
[#61](https://github.com/stainless-browser/stainless/issues/61).

It is a first slice, not a replacement for a general web search engine: the only source that
works without setup is Wikipedia. General web results need a SearXNG instance that you run or
trust.

## Use it

- Open **`stainless://search`**, or
- choose **Stainless Search** under Settings, Search engine, Manage search engines and site
  search, and make it the default, or
- type the keyword `search.stainless`, press Tab, and type a query for a single search.

DuckDuckGo stays the default search engine. Stainless Search is offered once per profile as an
ordinary engine entry; if you delete it, it is not added again. Direct navigation, site
searches and every other engine work as before.

The first time, the page shows the source list and sends nothing until you choose **Use these
sources**. The same list stays available under **Sources and privacy**.

## Sources

| Source | Default | Receives the query | Access | Attribution and terms | Key, cost |
| --- | --- | --- | --- | --- | --- |
| Wikipedia | On | `<language>.wikipedia.org` (Wikimedia Foundation) | MediaWiki Action API, `action=query&list=search`, 10 results | Each result names Wikipedia and links to the article; text is CC BY-SA 4.0. Follows the [API etiquette](https://www.mediawiki.org/wiki/API:Etiquette): one request per submitted query, an `Api-User-Agent` header naming the client | None |
| Wiktionary | Off | `<language>.wiktionary.org` (Wikimedia Foundation) | Same API | Same | None |
| Your SearXNG instance | On, but unused until you enter an address | The instance you entered, and whichever engines its operator enabled | [SearXNG Search API](https://docs.searxng.org/dev/search_api.html), `GET /search?q=...&format=json`, with the [options](#what-to-ask-the-instance-for) you set | Each result names the instance and the engines it reported | Yours to run |

Access methods were checked against the linked official pages on 2026-12-11. The language is a
Wikimedia language code such as `en` or `it`. A SearXNG address must be `https://`, or
`http://` on this computer only, with no sign-in details or query. The instance must have the
JSON output format enabled; many public instances disable it and answer HTTP 403, which the
page reports as a refusal.

Adding a source means adding an adapter in
`chrome/browser/stainless_search/adapters.cc` (request address, response parser) and an entry
in `search_prefs.cc`. No source is added without a row in the table above.

## Set up SearXNG

1. Run an instance, or use one you trust. [stainless-searxng](https://github.com/stainless-browser/stainless-searxng)
   runs one on your Mac with Docker, with JSON on. Its searches leave only through Tor or your own VPN, and fail if that
   connection drops.
2. Open `stainless://search`, then **Sources and privacy**, and enter the address. For stainless-searxng it is
   `http://127.0.0.1:21010`.
3. Choose **Test the instance**, then **Save**.
4. Turn off Wikipedia and Wiktionary if they should not see your address: Stainless asks them directly.

If the profile uses a proxy, let `127.0.0.1` skip it.

**Test the instance** asks for `/config` and then for `/search?format=json` without a query, which SearXNG refuses with
HTTP 400 if JSON is on and with 403 if it is off. So no search is sent, to nobody. It names what is wrong: nothing answers,
no answer in time, the profile's proxy or Tor, the certificate, a redirect, a sign-in, too many requests, not a SearXNG
instance, or JSON is off.

### What to ask the instance for

Under **What to ask the instance for** you can set the language, safe search, categories, and the only engines to use.
What you leave empty is not sent, and the instance decides. SearXNG ignores names it does not know and may then use all
its engines, so the test lists them. If you set categories and engines, SearXNG uses the engines of both.

**Add the instance as a search engine** adds *SearXNG* with the keyword `searxng` to the search engines, with the saved
address and these options. It opens the instance's own page, so the instance does not need JSON for it. To search there
from the address bar, make it the default in Settings. Choose the button again after a change.

### What SearXNG hides

Search engines get no cookies, sign-ins or browser fingerprint from you, but always the full query. Whether they see your
address depends on where the instance runs:

| Instance | Address the engines see | Who shares it |
| --- | --- | --- |
| On your Mac or at home | Yours | Your household |
| At home, through a VPN | The VPN's | Its other customers on that server |
| At home, through Tor | A Tor exit | Other Tor users |
| On your own server | The server's | Nobody else, if only you search there |
| A busy shared one | The instance's | Its other users, but whoever runs it can read your searches |

The page reminds you of this if the instance is on this Mac or in your network. None of this is anonymity: a query can
identify you.

### Search through Tor

Off by default. Under **Search through Tor**, enter the SOCKS address of a Tor that already runs: `127.0.0.1:9150` while
Tor Browser is open, or usually `127.0.0.1:9050` for a Tor of its own. Then save.

| Connection | With Tor on |
| --- | --- |
| Stainless to Wikipedia, Wiktionary or an instance elsewhere | Through Tor: they see a Tor exit instead of your address, and still the query |
| Stainless to an instance on your Mac or in your network | Direct, as Tor cannot reach it |
| Your own instance to the search engines | Not covered. Use Tor in the instance, as stainless-searxng does |
| Results and pages that you open | Not covered: they use the profile's normal connection |

- **If Tor does not run or cannot reach a source, that source fails.** Stainless never asks it another way, also not when
  Tor stops during a search.
- Tor looks up the names, not your Mac. These searches share no connection, cache or cookie with your pages, and do not
  use the profile's proxy. The profile's [firewall](firewall.md) still applies.
- `.onion` instances work, also with `http://`, and only with Tor.
- The page has no links to the sources' own results then, and the instance cannot be added as a search engine, because
  both would open without Tor.
- Sources may refuse Tor exits or ask them for a CAPTCHA. Each has 30 seconds to answer instead of 8.
- The connection to the SOCKS address is not encrypted, so use a Tor on your own Mac or network.

Stainless is not Tor Browser: it sends its ordinary user agent and language, and a query can identify you. It brings no
Tor of its own yet ([#14](https://github.com/stainless-browser/stainless/issues/14)).

## What each source receives

One `GET` request per enabled source per submitted query. Nothing is sent while you type.

| Sent | Not sent |
| --- | --- |
| The query text and the fixed options shown above | Cookies and stored sign-ins (the request omits credentials) |
| Your network address, or a [Tor](#search-through-tor) exit | A referrer |
| The browser's ordinary `User-Agent` and `Accept-Language` headers | History, open tabs, other profiles' data, or any identifier made for search |
| `Accept: application/json`; `Api-User-Agent` for Wikimedia | The query to any address a source redirects to: redirects are refused |

Requests use the profile's network settings, including a configured proxy, unless you turn on Tor. Responses are not
written to the HTTP cache. Stainless keeps no query log; the results page is an internal page
and is not written to browsing history. A query can itself identify you, so this is data
minimization, not anonymity.

### Compared with a proxying search engine

DuckDuckGo proxies partner requests through its own servers. A local aggregator cannot do
that without a proxy, and Stainless does not operate one.

| Technique | Local Stainless Search | With your own SearXNG instance | With [Tor](#search-through-tor) |
| --- | --- | --- | --- |
| Source sees the proxy, not you | No: each source sees your address | Only if the instance has [another address](#what-searxng-hides) than you; its operator sees you | Yes: they see an exit relay |
| No unique identifiers passed | Yes for cookies, sign-ins and referrer; the address remains | Same toward the instance | Yes; no address either |
| Only generic browser information | The ordinary user agent and language headers are sent | The instance chooses what it forwards | The ordinary user agent and language headers are sent |
| Random nearby location | No location is sent at all | No location is sent by Stainless | The location is that of the exit relay |

## Merging and ranking

- **Deduplication.** Two results are the same document when they share host (ignoring a
  leading `www.`), port, path (ignoring a trailing slash) and query after cleanup. Scheme and
  fragment are ignored. A source that lists one document twice counts once.
- **Ranking.** Reciprocal rank fusion: a result ranked `r` by a source scores
  `1 / (60 + r)`, summed over the sources that returned it. Ties go to the better single
  rank, then to the earlier source in the list, then to the address. Nothing about you, your
  history or the time of day enters the order.
- **Bounds.** At most 6 sources, 10 results per source, 30 merged results, a 512-byte query,
  512 KiB per response and 8 seconds per source.
- **Attribution.** Each result lists every source that returned it, its rank there, and the
  SearXNG engines when reported.

## Cleanup

Titles and snippets are reduced to plain text. Results that are not `http` or `https`
addresses, or that embed sign-in details, are dropped.

Tracking parameters are removed from result addresses: every `utm_*` name and `_hsenc`,
`_hsmi`, `dclid`, `fbclid`, `gbraid`, `gclid`, `gclsrc`, `igshid`, `mc_cid`, `mc_eid`,
`mkt_tok`, `msclkid`, `oly_anon_id`, `oly_enc_id`, `s_cid`, `srsltid`, `twclid`, `vero_conv`,
`vero_id`, `wbraid`, `wickedid` and `yclid`. Names match exactly, case-insensitively; every
other parameter keeps its position and encoding. Each result states which parameters were
removed, and each source has an **Open this search at** link to its own unmodified results.

Known redirect links are replaced by their destination, so opening a result does not tell a
redirect service which one was opened. A general web source such as SearXNG can pass these
through from the engines it queries. Only fixed host, path and parameter combinations are
recognized:

| Link | Destination taken from |
| --- | --- |
| `google.com/url` | `q` or `url` |
| `duckduckgo.com/l/` | `uddg` |
| `bing.com/ck/a` | `u`, when it is `a1` followed by the base64url address |
| `youtube.com/redirect` | `q` |
| `l.facebook.com/l.php`, `lm.facebook.com/l.php` | `u` |

The destination must be an `http` or `https` address without sign-in details; anything else
leaves the link as the source returned it. Tracking parameters are then removed from the
destination, and the result says **Opens directly instead of through** the redirect host.
No request is made to resolve a redirect.

Not done in this slice: AMP link rewriting, redirect links outside the table above (short
links and unknown services would need a request to resolve), and per-site exceptions. DuckDuckGo's Apache-2.0
[`tracking-parameters`](https://github.com/duckduckgo/privacy-configuration) rules were
reviewed (2026-12-11) and overlap this list, but no file is vendored: vendoring adds an update
and attribution duty and site exceptions that need their own tests. That decision, the wider
clean view of provider pages and removal reports stay with
[#13](https://github.com/stainless-browser/stainless/issues/13). The JSON sources used here
return no ads or sponsored placements.

## Failures

A failure is never shown as an empty result, and the query is never sent somewhere else to
make up for one.

| Shown | Meaning |
| --- | --- |
| Results, with "Partial" | Some sources failed; each is listed with its reason |
| No results | Every source answered and found nothing, or the ones that answered found nothing and the failed ones are listed |
| Search failed | No source answered |
| Nothing was sent | No source is on and set up, or the source list is not confirmed yet |
| Search stopped | You pressed Stop; running requests were cancelled |

A SearXNG instance names the engines that did not answer it, and the page lists them. If it found nothing and some engines
did not answer, that counts as a failure, not as no results.

Per-source reasons: no answer in 8 seconds (30 through Tor), Tor not running or not reaching the source, rate limit (HTTP 429 or the API's `ratelimited`
error), refusal (HTTP 401, 403, 407, 451 or a denied API error), refused redirect, other HTTP
error, network failure, and an unreadable response. A CAPTCHA or other challenge page is not
JSON, so it is reported as unreadable or refused; Stainless does not try to pass it.

## Local summaries

The existing opt-in [local summary](local-services.md#local-page-and-search-result-summaries)
accepts this page as a search results page. **Summarize search results** reads the visible
titles and snippets, cites them by number and fetches nothing. It needs the summaries feature
turned on and its model pack installed, runs only when asked, and is unavailable in Incognito
and Guest. Search works the same without it.

## Decisions

| Question in #61 | Decision | Why |
| --- | --- | --- |
| Reuse SearXNG or a small local adapter core | Both, at different layers: a small in-browser adapter core, with SearXNG as one adapter | Embedding SearXNG would add a Python service to the app. The adapter core and its page are under 2,000 lines of browser code with fixed bounds, and reuses the browser's network stack, proxy settings and sandboxing. SearXNG keeps the job it is good at: scraping many engines behind an instance its user controls. |
| Local only or user-configured self-hosting | Local by default, self-hosted SearXNG when the user enters an address | Matches the roadmap's direct-fetch rule. |
| Stainless-hosted proxy | Not built, not proposed | It would conflict with the no-proxy contract in the [roadmap](roadmap.md). |
| Separate repository | Not now | The interface is one C++ class and two adapter functions; a second repository would only add release coupling. Revisit if another client needs it. |
| First provider set | Wikimedia projects and user-run SearXNG | Both have a documented, permitted JSON interface with no key. Bing's search APIs were retired in 2025, DuckDuckGo publishes no full-result API, and Brave's needs a key. Keyed providers need secret storage that is not built yet. |
| Navigate-or-search classification | Chromium's omnibox logic, unchanged | The engine is an ordinary search engine entry, so URLs and site searches behave as before. `url_predictor` is not needed. |

The browser interface is `stainless_search::SearchAggregator` (one query, a list of sources,
one outcome with results and per-source reports). It ships inside the browser and is versioned
with it; there is no separate compatibility surface.

## Status against #61

| Requirement | Status |
| --- | --- |
| R1 Stainless integration | Done for the in-browser page and engine entry. |
| R2 Genuine aggregation | Done for two adapter kinds and three sources. General web coverage depends on a user-run SearXNG instance. |
| R3 Clean, inspectable results | Partly: tracking parameters, known redirect links, plain-text results, original-source links and removal notes. AMP rewriting, other redirect services and provider-page cleaning remain in #13. |
| R4 Explicit privacy boundaries | Done for this slice and tested against synthetic endpoints. |
| R5 Optional local summaries | Works through the existing summary feature, from snippets only. |
| R6 Honest failures | Done for the listed cases. |
| R7 Sustainable access | Documented for the three sources. One small [live check](#live-check) recorded latency and source diversity for the two Wikimedia sources. Result quality was not measured, so no further default was selected. |

## Stored settings

Profile preferences: `stainless.search.sources`, `stainless.search.wiki_language`,
`stainless.search.searxng_url`, `stainless.search.searxng_options`, `stainless.search.tor`,
`stainless.search.sources_reviewed` and
`stainless.search.engine_installed`. They are not part of
[settings transfer](settings-transfer.md).

## Verification

Checked on 2026-12-11 at Chromium 159.0.8154.34 with patch 0051; build details are in
[the source evidence](build-macos.md#stainless-search-source-evidence). The automated tests
use synthetic data only and contact no real source.

- `stainless_privacy_unittests --gtest_filter='StainlessSearch*'`: cleanup, deduplication,
  ranking, both adapters, settings validation, request contents, failures, redirects,
  timeout, size limit and cancellation.
- The headless smoke tests three addresses of a synthetic instance and searches there, with Wikipedia off.
  With a synthetic SOCKS server it searches an onion address, stops the server, and checks that both sources fail and that
  the browser looked up neither name itself.
- `stainless_command_palette_tests --gtest_filter='StainlessSearchBrowserTest.*'`, in an
  [isolated VM](build-macos.md#native-macos-gui-test-isolation): the confirmation gate, request headers and
  absence of cookies seen by local test servers, disabled and unconfigured sources, every
  failure state, Stop, settings validation, the address bar flow and the summary evidence.
  All 8 pass, and the complete `Stainless*` suite passes with them (166 tests).

All 23 unit tests passed then.

### Live check

One pass through the built browser in the same VM, driven by its matching ChromeDriver, on
2026-12-11 from one network. Wikipedia and Wiktionary were on, in
English. Ten fixed, neutral queries were sent once each, two seconds apart: one request per
source per query, as the product sends them.

| Measure | Result |
| --- | --- |
| Before confirming sources | State `needs_review`, nothing sent |
| Time from opening the results address to the final state | 343 to 549 ms, median 393 ms, including page load |
| Queries with results | 9 of 10, each with 20 merged results: 10 per source, from 2 hosts |
| Results found by both sources | 0: the two sites do not share addresses |
| Invented query | `no_results` from both sources, shown as no results, not as a failure |
| Source failures, refusals, rate limits | None |

This is one observation of availability and latency, not a benchmark, and it says nothing
about result quality or about other networks. No SearXNG instance was contacted: none is
operated or endorsed by this project.
