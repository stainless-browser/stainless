# Stainless internal addresses

Every page of the browser opens at a `stainless://` address and shows that address, for example
`stainless://settings`, `stainless://vault`, `stainless://flags` or `stainless://gpu`. You never have to
type `chrome://`. If you do, it still works and turns into `stainless://`.

Older previews know fewer addresses. Preview.19 opens the main pages, including `stainless://vault`, but
refuses others such as `stainless://flags`. Preview.18 opens the vault only at `chrome://vault`.

## Pages

`stainless://chrome-urls` lists all pages, and the address bar suggests them while you type.

These are pages of Stainless itself: `stainless://search` ([Stainless Search](search-aggregator.md)),
`stainless://vault` ([vault](vault.md)), `stainless://sync` ([sync](sync-server.md)),
`stainless://vpn` ([VPN](vpn.md)), `stainless://usage` ([resources](resource-overview.md)), `stainless://whats-new`
([release notes](install-macos.md#whats-new)) and, only in a Relay profile, `stainless://relay`
([its settings](relay-profile.md#changing-the-settings)). The others come with Chromium. An address does not turn
on a page that is off.

Commands work too when you type them: `stainless://restart`, `stainless://quit` and the
debugging commands at the end of the list. `stainless://newtab` opens a new tab page, whose address bar
stays empty.

Native redirects still apply. For example, `stainless://help/` displays
`stainless://settings/help`, and `/settings/addresses` becomes
`/settings/contactInfo`. Removed Google-service settings still return to the
local Settings root. No sync, account, cloud-import or removed extension
capability is restored. Incognito and managed forced-private routing retain
the same restrictions as their canonical addresses.

Texts, link previews, dialogs, copied addresses and the address bar all say `stainless://`. An address
that resolves to an extension's own page shows that page's address, not a Stainless one.

`chrome://` remains visible in tools for developers, such as DevTools, and to scripts and extensions,
because it is the origin of these pages.

## Origins and restrictions

This is an address alias, **not a renamed privileged origin**. The Settings
document, JavaScript `location`, resource imports, WebUI controller/bindings,
CSP and renderer/site-isolation checks still use `chrome://settings`.
Native page identity/page-info and exclusion from ordinary browsing history
also retain their canonical behavior.
Native code must distinguish `WebContents::GetLastCommittedURL()` (the virtual
address) from the frame/entry's canonical URL when checking origin or page type.
Trust checks must also use the committed origin and error-document state.
DevTools, ChromeDriver, protocol identifiers, user-agent tokens and Chromium
credits remain compatible and accurately attributed.

`stainless` is reserved for in-browser navigation. Isolated apps and saved
custom protocol handlers cannot claim it or make it renderer-safe.
It is not registered with macOS, a website or an external application, or added
to renderer-safe, secure, WebUI or CORS schemes. A rejecting, navigation-only loader turns
unrewritten addresses into local error pages; it serves no resources.
Websites and extension renderers gain no ability to request or serve privileged
content through it.
Existing canonical WebUI links and same-document Settings routes remain the
renderer navigation path.

Code uses three steps:

| Step | Where |
| --- | --- |
| An address that the user or the browser opens is resolved to `chrome:` | `ResolveStainlessURL()` in `Navigate()` |
| A page's own (virtual) address becomes `stainless:` | `IsStainlessInternalPage()`, for all listed pages except the new tab page, print preview and parts of the window, which native code finds by address |
| Any `chrome:` address left is shown and copied as `stainless:` | `url_formatter::GetDisplayedURL()`, used by `FormatUrl()` and the omnibox; for texts, `_StainlessMessage()` in grit |

Only addresses that the user or the browser chose are resolved. Websites can't open either form,
and extensions get the same refusals for `stainless://quit` as for `chrome://quit`.

Addresses with credentials or a port are not resolved. They and unknown addresses fail locally instead of
opening an external handler, resolving a network host or falling back to search. Malformed
addresses typed in the address bar use the local error destination `stainless://invalid/`.
`chrome-untrusted://` and `devtools://` have no Stainless form.

## Checks

The headless smoke test opens pages with both addresses and compares what they show.
`stainless_privacy_unittests --gtest_filter='StainlessURL*'` covers resolving and showing. The browser
tests in `stainless_internal_urls_browsertest.cc` need a Mac that nobody is using, see
[build guide](build-macos.md#native-macos-gui-test-isolation).

## Verified in November 2026

**Verified source, 2026-11-15:** clean commit
`1ee39fc28381b04c09ba77838b6effe05390852e` builds the complete fourteen-patch
browser, matching ChromeDriver and native helpers with eight browser build jobs
on Apple Silicon macOS 26.6, Xcode/SDK 27.2 and Rust 1.99.1. The separate cache
is `~/Library/Caches/StainlessBuildIdentity-7935dc80/`; the app's adjacent
`stainless-build.json` records that commit with `dirty: false` and all fourteen
patch hashes. The thirteen earlier patch files, tool/GN/product/schema pins,
previous source caches and preview candidates are unchanged.

Fresh [official Mac Stable metadata](https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Mac&num=1)
and [source VERSION](https://chromium.googlesource.com/chromium/src/+/b8c2be851f62f6a394ec57955d7f31335d7cb6d4/chrome/VERSION?format=TEXT)
still agree on **158.0.8127.37** /
`b8c2be851f62f6a394ec57955d7f31335d7cb6d4` at **2026-11-15T19:39:43Z**.
The new patch's SHA-256 is
`d2c73094e61b1861db0993f6d36462f39ac1166fc7a31cec5de1a4756eeae920`.

All **54 native result cases plus five PRE stages pass in three complete
launcher runs**, with retries disabled: **177 successful launched tests**.
This retains the palette, shortcuts/keymaps, resource overview, saved-history
privacy and local-profile journeys alongside the new alias cases.
The 98 locked Rust tests, existing offscreen AppKit/recovery checks, formatting,
Clippy, release-tool build, source settings/import fixtures, RustSec audit and
strict ordered patch checks also pass. Five opt-in real-payload tests still
need authorized release packages and remain unrun. No meaningful tests were
removed; the previously documented upstream WebUI aggregate gap is not waived
by the dedicated fixture.

| Verified binary | SHA-256 |
| --- | --- |
| Browser launcher | `5b70f251e8084e76a239e1123a5391ab00a4e994e77c5d62e0857176bfda74cd` |
| Active Stainless Framework | `5f6316e72f60ea7c580f3ad3de01c50d6e77c21d0f8c4b22b54183d5f9442137` |
| Matching ChromeDriver | `f6f2de1ae8255d943b78621176a5ab32e04803fafbf9f7d3f3c05415eca6aefc` |
| Native browser fixture | `4f637d30b496ff8ce2741496bfd2ac9825f033d970b9f249381e6175c2f37344` |
| Native updater executable | `378de3f69dac302863ba886077ebaf3333e105f14f4312f1e957f62d6aa16600` |

The focused Chromium fixture in `stainless_command_palette_tests` exercises
the actual visible address/model, canonical origin, typed navigation, native
commands, deep links, reload/history, unavailable routes, local errors,
renderer request/CSP restrictions and forced Incognito. The existing
local-profile roster fixture uses the new address. The full-browser smoke
also opens Settings through it and retains the removed-service/import checks.
The final exact app/driver smoke passes ordinary browsing, downloads,
DevTools/PDF, persistence, private/Safe Mode restrictions, rejected self-signed
TLS and trusted HTTPS, an out-of-process cross-origin iframe and six owned
renderers checked with `sandbox_check`. It records zero Google-service URL
requests during the bounded 30-second idle window plus browsing sequence,
not an all-time no-network guarantee.

The updater's separate offscreen AppKit fixture checks its unchanged S icon,
empty adjacent title, accessible identity and tooltip across ready, busy,
error and recovery states, plus visible failure for missing artwork.
These checks do not establish physical VoiceOver/keyboard behavior, an
installed feature, clean-Mac installation or an authorized automatic update.
Headless runs retain display/CVDisplayLink fallback and occasional child-reaping
diagnostics. The unchanged release crate reports an unused `serde_json`
dependency warning in a full workspace release build; native Apple stripping
and signature verification pass without the former rust-objcopy warnings.
No installer, package, installation or publication is produced. Licensing and
the [release gates](phase-one.md#release-evidence) remain open.

## Look of the pages

`stainless://search`, `stainless://vault`, `stainless://sync`, `stainless://vpn`, `stainless://usage`, `stainless://relay` and `stainless://whats-new` share one
stylesheet, `chrome/browser/stainless_pages/page_style.cc`: one sheet of glass over the steel and teal ribbons of the logo.
`AddPageSource` serves it as `stainless.css`. A new page links that first and adds only what is special to it.

- The pages are dark by default. **Settings > Appearance > Look of Stainless pages** changes that for one profile to Light or
  Same as the browser. An open page changes when it is loaded again. Websites are not affected.
- With Reduce transparency or Increase contrast in macOS, the sheet is solid.
- The main action is teal: a form's submit button, or `class="main"`. Everything else is plain, and `class="danger"` marks
  what deletes or removes something.
- `class="question"` frames something that waits for an answer, `class="key"` a key or code to copy.
- Text meets WCAG AA contrast in both looks, over every part of the background. Check that again if you change a color.
