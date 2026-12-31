# Local resource overview

Stainless adds **View > Resource Overview...** and the same entry in the
browser's three-dot menu on macOS. It is a browser-owned native view with
[safe manual controls](#manual-controls), not a replacement shell or the complete
[#29 resource manager](https://github.com/stainless-browser/stainless/issues/29).
The network, battery and site storage columns are new in preview.17.

## Metrics and attribution

The view reuses Chromium's task-manager providers, process groups and background
CPU/memory sampling and network byte counts. It does not scrape the OS process list or inspect other apps.
There is one row per represented process, even when multiple visible tabs share it.

| Column | Meaning |
| --- | --- |
| Process / this window's tabs | Generic Browser, GPU or Utility type, or the titles of this window's tabs associated with a renderer process. Untitled tabs do not fall back to URLs. |
| Process ID | Chromium's actual browser-owned process identifier, shown for reference. It is not an editable input. |
| Attribution | Browser/GPU/utility totals are shared across this browser instance. Renderer totals are shared process measurements with approximate tab attribution, never evenly divided among tabs. |
| CPU (%) | Chromium's last completed background sample for the whole process. 100% represents one CPU core; multithreaded processes can exceed 100%. |
| Memory footprint (MiB) | Chromium's process footprint in mebibytes, rounded to one decimal place. 1 MiB is 1,048,576 bytes. It is not an exact tab allocation, JS heap, or total physical RAM impact. |
| Network (KiB/s) | Data the whole process sent and received during Chromium's last sample, in kibibytes per second, rounded to one decimal place. 1 KiB is 1,024 bytes. It is a rate, not a running total. |
| Battery use, estimate (W) | Average power of the whole process over about the last five seconds, in watts, from the energy that macOS counts for it. |
| Site storage (MiB) | What the sites of the row's tabs keep in databases, service worker caches and files, in mebibytes, rounded to one decimal place. **n/a** for rows without a website. |

Renderer rows can include out-of-process frames and cached renderers associated
with an owned tab. Their process totals can also include other tabs, workers and
engine overhead. Browser, GPU and utility processes cannot be allocated reliably
to individual windows or profiles. No complete profile/browser total is claimed;
unrepresented background/extension/worker processes are not silently counted as
zero. Dedicated extension, workspace, agent and model attribution remains later work.

Network traffic follows the tab that asked for it. Chromium credits traffic it cannot link to
a tab, such as the browser's own requests, to the Browser row, which can include other
profiles. The first network sample can contain data counted before the overview asked for
rates, for example while the background tab memory limit was sampling. The overview skips that
sample, so network readings can appear a moment after CPU and memory.

Battery use is an **estimate**. It is the change in the energy counter that macOS keeps for each process,
divided by the time between two readings. It is not a reading of the battery: the screen is not in it, and
macOS does not say how completely it covers graphics and wireless work. The value is shown on mains
power too. It is for comparing rows, not for working out how long the battery will last. A Mac that does
not count energy per process shows **Unavailable**.

Site storage comes from Chromium's storage quota system and is read again about every ten seconds
while the overview is open. It belongs to the site, not to the tab: two tabs of the same site show the
same amount, and it stays when the tab closes, so the column cannot be added up. It covers exactly the
address in the tab, so another subdomain counts separately, and so does what other sites embedded in
the page store. Cookies, `localStorage` and the cache of loaded files are not part of it. An Incognito
window shows only what that session keeps, which is gone when the session ends. If one site of a row
cannot be read, the row says **Unavailable** instead of showing a total that is too low.

**Collecting...** means no completed Chromium sample has reached the view yet.
**Unavailable** means there is no valid measurement, not zero. A tab without a
current renderer remains visible with unavailable CPU/memory and an explanation;
opening the overview does not load or resume it. Use that tab's ordinary loading
or reload controls, or keep the overview open for a sample.
Persistent unavailable readings can be retried by closing and reopening the view.
CPU availability is carried through the existing sampler rather than its legacy
zero-on-error getter, which remains compatible for prior consumers. A missing
process in a memory-dump response clears its prior footprint instead of displaying
that stale value as a fresh reading.

## Privacy, ownership and lifetime

Only tabs in the exact owning window and its actual Chromium profile context
contribute titles. Normal views do not display other windows' or Incognito titles,
URLs or contents. Private views do not display normal or other private windows'
tab details. Profile association uses Chromium's tab IDs and live renderer browser
contexts, not profile-name matching or an external metadata registry.

Shared Browser/GPU/Utility **numbers** can include other normal or private profiles
in the same browser instance, but their task titles and URLs are never shown.
Other managed roots' separate browser instances are outside this task-manager
instance and are not inspected. This is not encryption or an OS-enforced
same-user isolation claim.

Everything stays in the browser process and transient native view state. There
is no history persistence, export, telemetry, account, cloud endpoint, helper
protocol, root privilege or new runtime service. The view requests only CPU,
memory and network-rate refreshes at Chromium's one-second observer cadence, and reads the energy
counters and site storage itself, less often. Closing it or its
owner removes its tab/provider observers and clears its rows. If another resource
view or Chromium Task Manager is open, Chromium retains only the refresh work
required by those remaining observers.
The browser's separate [saved-history privacy restrictions](history-privacy.md)
also apply; the overview is not a history collector.

Tab insertion, title changes, movement, renderer task replacement and removal
update the native rows. Selection follows the same task identity; removing a
selected task does not select an unrelated process. Closing an owner closes its
view. Opening, reopening and menu dispatch retain normal-window, profile,
blocked-tab, modal and closing-owner restrictions. Incognito and managed startup
Safe Mode can inspect and control their own tabs without changing their mode.
The fixed keyboard/keymap action schema is unchanged.

## Manual controls

Five buttons act on the selected row. Each one is enabled only for rows it can act
on, refuses unsafe cases with the tab titles and reasons in a polite live status, and
never touches other windows, profiles or Incognito tabs.

| Control | Rows | What it does |
| --- | --- | --- |
| **Hibernate tabs** | Renderer rows | Discards the row's tabs through Chromium's tab lifecycle, the same mechanism as Memory Saver. The tab keeps its title, history and position, frees its renderer memory and reloads when you switch to it. `document.wasDiscarded` is true after that reload. |
| **Wake tab** | Tabs without a renderer | Loads a hibernated or not-yet-loaded tab again without switching to it. A crashed tab reloads like the crash page's **Reload**, asking before it resubmits form data. |
| **End process** | Renderer rows | Terminates the renderer process. Its tabs show Chromium's crash page and become **Wake tab** rows. |
| **Pause** | Renderer rows | Freezes the row's background tabs; see [Pause and resume](#pause-and-resume). |
| **Resume** | Renderer rows | Removes the pause from the row's paused tabs. |

Hibernate tabs uses Chromium's own urgent-discard protections
(`DiscardEligibilityPolicy`), ignoring only how recently a tab was visible because the
request is explicit. It refuses, and changes nothing, when any tab in the row:

- is visible or the window's active tab;
- may have unsaved input: form interaction, user edits, or a page that would ask
  **Leave site?** (a `beforeunload` handler after user activation);
- is playing video or audio, recently played audio, or shows picture-in-picture;
- is using the camera or microphone, or capturing or sharing a tab, window or screen;
- is connected to a Bluetooth or USB device, shows a PDF, or has DevTools open;
- is pinned, or kept active by a site setting, policy, extension or app window;
- has a state Chromium could not check.

End process is explicit too, so visibility, pinning and keep-active preferences do not
block it. Every input, media, capture, device, PDF, DevTools and unchecked reason above
still does, as does a tab with only some of its frames in that process (reload that tab
instead). It also refuses when the process runs anything outside this window's tabs:
another window's or profile's tab, an extension, DevTools, a guest view or a shared
worker. Only the row's page-owned dedicated workers and restartable service workers may
share it. Those other users are not named. Browser, GPU and utility processes cannot be
ended or hibernated here. Chromium's Task Manager keeps its own, unfiltered
**End process**.

These controls change no saved setting and send nothing off the device.

### Pause and resume

**Pause** asks Chromium's freezing policy to freeze each background tab in the row. A frozen
page runs no scripts, timers or network work, but keeps its page, scroll position and form
input in memory; nothing is reloaded. The tab title shows **(paused)** once Chromium has
frozen it.

Chromium decides when freezing is safe. It keeps a paused tab running, shown as
**(pause waiting)** with the reasons, while the page:

- was shown in the last few minutes;
- plays audio, uses the camera or microphone, or captures or shares a screen;
- is connected to a USB, Bluetooth, HID or serial device, or has a real-time (WebRTC)
  connection;
- holds a Web Lock or IndexedDB lock, is still loading, may show notifications, or is kept
  active by a setting or a browser page;
- shares scripting with another page that keeps running.

It freezes the tab once none of these apply. The selected tab and any visible tab cannot be
paused. Selecting a paused tab resumes it for good; **Resume** does the same without selecting
it. Pauses last until then, the tab closes or the browser quits; they are not saved.

### Background tab memory limit

**Background tab memory limit** is **Off** by default. It is a per-profile, unsynced setting
(`stainless.resources.background_tab_memory_limit_mb`) with the choices 512 MB, 1 GB, 2 GB and
4 GB. Private windows show their profile's limit and follow it, but cannot change it.

While a limit is set, the browser samples renderer memory footprints every 10 seconds, even
with this view closed. When a renderer of this profile, or of its private windows, uses more
than the limit, it hibernates that renderer's tabs only if every page in the renderer is a
background tab that **Hibernate tabs** would allow: no selected or visible tab, no possible
unsaved input, media, capture, devices, PDF, DevTools, pinning or keep-active setting, and
nothing outside a tab such as an extension. Otherwise it keeps the renderer running. The view
shows the last decision with the measured footprint and, when it kept the tabs running, why.
It names only tabs that are still open in its own window and counts the others as "tabs in
other windows"; the limiter keeps no titles, so closed or private tabs are never named. Hibernated tabs reload when selected, as with **Hibernate tabs**.

With the limit off, nothing is sampled and nothing is hibernated automatically. Limits use
Chromium's approximate process footprint, so a renderer shared by several tabs is judged as a
whole. Turning the limit off clears the last decision.

### Automatic tab sleep

**Sleep background tabs after** puts a background tab to sleep once it has been hidden for the
chosen time: 5, 15 or 30 minutes, 1 hour (the default), 2 hours, 4 hours or **Never**. It is a
per-profile, unsynced setting (`stainless.resources.tab_sleep_minutes`). Private windows show
their profile's choice and follow it, but cannot change it.

Sleeping is the same hibernation as **Hibernate tabs**: the tab stays in the tab strip with its
title, address and history, its renderer is released, and it reloads when selected. Once a
minute the browser looks for tabs of the profile that have been hidden for the whole time and
sleeps only those that **Hibernate tabs** would allow. A tab keeps running while it is selected
or visible, pinned, playing or capturing media, connected to a device, showing a PDF, open in
DevTools, set to keep active, or holding possible unsaved input (a form field, a
"Leave site?" handler). Nothing is sampled or measured for this; only the time since the tab
was last shown counts.

Playing media always keeps a tab awake: a video that is playing, any sound, sound that stopped
less than a minute ago, and picture-in-picture. This also applies to **Hibernate tabs**, **End
process** and the memory limit. Chromium itself pauses a muted video, or one without a sound
track, when its tab is hidden, so that video counts as paused, not playing.

A page can also hold work that it neither saves nor reports, such as a drawing. So a tab you
clicked or typed in since it loaded is **paused** instead, as with **Pause**: its page stays in memory
as it is and continues when you select the tab. This frees less memory. Tabs you only looked at or
scrolled are hibernated.

A hibernated tab can still lose a scroll position or the position of a paused video. The memory this frees is measured in the
[benchmark](benchmarks.md#tab-sleep).

## Use per space

Below the table, each open [space](spaces.md) of the profile has a line with its number of tabs and the memory
and CPU of their renderers. A renderer that spaces share counts in full in each of them, so the lines
can add up to more than the total. If one renderer of a space is not measured yet, the sum says so
instead of showing a number that is too low. Tabs of other profiles, and of private windows, are not
part of it.

## Navigation and limits

The table receives initial focus. Arrow keys, Home/End and scrolling use
Chromium's native table behavior. Tab/Shift+Tab move between the table, the enabled
controls and Close; a control that becomes unavailable returns focus to the table.
Return in the table does not run a control. Escape or Close dismisses and requests
focus restoration to the live owner.
Headers, the table name and unavailable status use native accessibility and
localized resources. New Stainless labels follow the existing untranslated
resource convention; physical keyboard/VoiceOver evidence remains separate.

The view does not activate tabs. Extension, workspace, agent and model
metrics and dashboard adapters are not implemented here. No numerical performance or
reliability gate is introduced.
Ordinary browsing is unchanged. Chromium's existing Task Manager keeps its
entry points and controls.
**The upstream Task Manager is a separate browser-instance-wide surface; it does
not inherit this overview's window-scoped detail filtering.**

## Verification

The focused native resource journeys are part of the existing
`stainless_command_palette_tests` target. They use fictional loopback pages,
owned headless Chromium profiles and the real task-manager providers, not a
mock table, installed Chrome, desktop input or the real Keychain.
See the [native build/run commands](build-macos.md#browser-command-palette).
Use `--gtest_filter='StainlessResourceOverview*:StainlessResourceControls*'` for just this slice.

**Network column, 2026-12-24:** the 55-patch browser and native fixture compile on Chromium
160.0.8195.45. The new `NetworkRatesCoverOnlyTrafficWhileOpen` journey and the extended ones have
not been run yet; they need an isolated macOS session.

**Verified tab sleep, 2026-12-12:** the 52-patch browser and native fixture passed the three
tab sleep journeys in an isolated Tart macOS 26.6 VM with no viewer or forwarded input. Tabs
hidden for less than the chosen time, selected tabs and a "Leave site?" tab kept running;
long-hidden background tabs slept, a private window's included, and reloaded as discarded
pages. A background tab playing a video with sound stayed awake however long it was hidden,
as did a tab marked audible. The control shows 1 hour by default, **Never** when off, and is
disabled in private windows. All 169 tests of the documented `Stainless*` run passed.

**Verified pause and memory limit, 2026-11-28:** the 49-patch browser and native fixture,
built through `./tools/stainless compile --native-tests`, passed the four
`StainlessResourceControlsBrowserTest` journeys in an isolated Tart macOS 26.6 VM: a paused
background tab froze and selecting it resumed it, **Resume** unfroze a tab and a just-shown tab
waited with its reason, the limit was off and sampled nothing by default, and with a limit the
safe background tab was hibernated while the selected tab and a "Leave site?" tab kept running.
All nine existing resource journeys passed in the same 148-test native run.

**Verified controls, 2026-11-25:** the 36-patch browser (Chromium 159.0.8154.34), its
ChromeDriver and the native fixture were built through `./tools/stainless compile` and
run in an isolated Tart macOS 26.6 VM with no viewer or forwarded input. All nine resource
journeys, including the hibernate/wake and end-process tests, passed three repeated runs
(27 passes). They cover refusal of the visible active tab and of a "Leave site?" page, a
real discard (`document.wasDiscarded` after Wake), refusal of a renderer shared with another
window without naming it, refusal of an iframe-only process, and ending then waking a
renderer used only by this window. The built-app smoke passed in the same VM, including the
About and `chrome://version` lines and zero Google-service requests.
In the same full native run, push messaging, palette, shortcut, keymap, history, profiles,
translation, OCR and image-description suites passed. Nine local-worker, caption and
internal-URL tests fail identically with the pre-change OCR runtime; they are earlier
Chromium 159 regressions in suites this change does not touch, not results of it.

**Verified eleven-patch source, 2026-11-15:** the complete browser, matching
ChromeDriver and native fixture built from clean source
`9b64a538cc330787f84de9197c533af2e2b77840` on Apple Silicon macOS 26.6,
Xcode/SDK 27.2, with eight build jobs. That source/app and its
`stainless-build.json` are now preserved in the APFS-cloned
`~/Library/Caches/StainlessBuildResourceOverviewBeforeHistory-b98f3e6f/`,
recording that commit with `dirty: false` and all eleven patch hashes.
The separately verified [twelve-patch history follow-up](history-privacy.md#verification)
also reran all seven resource journeys and the full retained native suite, and is
preserved in `StainlessBuildHistoryVerified-b98f3e6f/`. The original
`StainlessBuildResourceOverview-b98f3e6f/` cache is reused for versioned local candidates.
All ten prior patch files and the earlier keymap cache/framework remain unchanged.
No upstream, toolchain, GN argument, product or profile-schema pin changed.

Fresh official [Mac Stable metadata](https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Mac&num=1)
and [full source VERSION](https://chromium.googlesource.com/chromium/src/+/b8c2be851f62f6a394ec57955d7f31335d7cb6d4/chrome/VERSION?format=TEXT)
still agree on **158.0.8127.37 /
`b8c2be851f62f6a394ec57955d7f31335d7cb6d4`** at
**2026-11-15T02:42:46Z**, after the browser build.

All **seven resource journeys pass four runs each** without launcher retries,
including their run inside the complete native suite: **28 resource passes**.
The full suite passes all **35 final tests plus four automatic restart PRE
stages**, retaining palette, shortcut and keymap behavior. Real loopback
workloads allocate fictional buffers in two tabs sharing one actual renderer,
then add an out-of-process iframe. The displayed process IDs, CPU readings and
MiB conversion match Chromium's live providers exactly; the shared renderer
appears once with only owned titles. Other windows/profiles/private titles and
URLs stay hidden. Live title/move/removal, no-renderer/failed-sample states,
native keyboard/focus, owner close, Safe Mode and forced private observation pass.
These are measurements and behavior checks, not machine-wide CPU thresholds.

The exact app/driver smoke also passes ordinary browsing, settings and repeat
import, removed-service controls/backend denial, persistence and private
isolation, managed Safe Mode and normal return, rejected self-signed TLS,
trusted HTTPS, an out-of-process iframe and **six owned sandboxed renderers**.
It records **zero Google-service URL requests** during 30 seconds of idle plus
browsing. The 97 locked Rust tests, existing offscreen native chooser/recovery,
formatting, Clippy, release-tool build, source settings/import fixtures, four
targeted Grit tests, RustSec audit and post-build strict patch check pass.

| Retained eleven-patch binary | SHA-256 |
| --- | --- |
| Browser launcher | `5b70f251e8084e76a239e1123a5391ab00a4e994e77c5d62e0857176bfda74cd` |
| Stainless Framework | `115fad2f68e5a9a41c8e841ddfad5ed90c1840ae34750cbef42619b4372cedd2` |
| Matching ChromeDriver | `591c5e0e74479ba0c765b3ba78e878b4f9c771c633168e172e97221b0b1920fa` |
| Native fixture | `596a5aea310c47b254fffb25ad8073c63f9ed0a42a4bc0c882ba3830076842d3` |

Headless logs retain virtual-display/CVDisplayLink fallback, ignored cloud-policy,
existing actor-metadata `NOTIMPLEMENTED`, occasional child-reaping diagnostics
and expected unavailable-command/sampler warnings. A separate probe of the
upstream `unit_tests` object aggregate pulls password-manager WebUI tests that
still expect Google-service controls removed by unchanged patch 0006; those
tests fail 107 TypeScript checks. Their sources/targets remain intact, and this
is not a claim that the full upstream unit suite passes.
Five opt-in real-payload Rust tests still require release packages and remain
ignored. Owned fixture homes, browsers and loopback servers are cleaned up;
the build and verification logs are retained.

Source/browser checks do not satisfy installed native workflows, physical
keyboard/VoiceOver accessibility, clean-Mac installation, authorized updates,
publication/licensing or the full Phase 1/#4/#6/#7/#8/#29 gates. That eleven-patch
source run produced no installer or installed-preview update; see the separately
versioned [local development candidate](install-macos.md#local-development-candidate).
