# Resources

**Resources** in the three-dot menu or the View menu opens `stainless://usage`. The page shows what the tabs of its
window use on this Mac, and can put them to sleep, pause them or end their processes. The **Resources** button of the
[new tab page](new-tab-dashboard.md) opens it too.

It does not cover everything that [#29](https://github.com/stainless-browser/stainless/issues/29) asks for: agents and
models are not listed yet.

## What the page shows

At the top: how many tabs are open and asleep, the memory of all listed processes, and
[each open space](#use-per-space). Below, each row is one process with the tabs that share it. A tab without a process
has a row of its own and is marked **Asleep**, or **Stopped** after a crash.

| Column | Meaning |
| --- | --- |
| Tab or process | The first tab in the process, and which others share it. Or the browser itself, graphics, a helper or an extension. |
| CPU | Chromium's last finished sample for the whole process. 100% is one CPU core, so a process can show more. |
| Memory | The memory that macOS counts for the whole process, with its frames, workers and pages kept for going back. 1 MB here is 1,048,576 bytes. It is not exactly what one tab needs. |
| Network | Data that the process sent and received per second in the last sample. 1 KB here is 1,024 bytes. |
| Battery (est.) | Average power of the process over about five seconds, in watts, from the energy that macOS counts for it. |
| Site storage | What the sites of the tabs keep in databases, service worker caches and files. **n/a** for rows without a website. |

**Measuring** means that no sample has arrived yet. **Unknown** means that there is no valid value, which is not zero.
Only a tab without a process shows zero. The bars compare the rows with each other.

- **Shared numbers.** A process is never divided among its tabs. The browser, graphics and helper processes also work
  for other windows and profiles, and the page says so. Processes that the page cannot link to this window are not
  listed, so the sum is not the use of the whole browser.
- **Extensions.** An extension of this profile has a row while it runs in the background. What its scripts do inside
  a page counts for that page. Extensions of other profiles are not listed.
- **Network.** Traffic counts for the tab that asked for it. What Chromium cannot link to a tab counts for the browser.
  The first sample is skipped, because it can contain data from before the page was opened.
- **Battery.** This is an estimate for comparing rows, not a reading of the battery. The screen is not in it, and macOS
  does not say how completely it covers graphics and wireless work. It is also shown on mains power. A Mac that does not
  count energy per process shows **Unknown**.
- **Site storage.** It belongs to the site, not to the tab. Two tabs of one site show the same amount, and it stays when
  the tab closes. It covers exactly the address in the tab, without other subdomains and embedded sites. Cookies,
  `localStorage` and the cache of loaded files are not in it. It is read about every ten seconds. Incognito shows what
  that session keeps.

## Privacy

- Only tabs of the page's own window have a title, address or icon there. Other windows, other profiles and Incognito
  are never named. The numbers of shared processes can include them.
- While [private details are hidden](screen-privacy.md), titles, icons and names of spaces and extensions are hidden too.
- Everything stays on this Mac. Nothing is saved, and there is no export or telemetry.
- The page measures only while you see it. In the background or closed it measures nothing, except what the
  [memory limit](#background-tab-memory-limit) needs.

## Manual controls

Choose a row to see what can be done with it. Each button refuses unsafe cases with the tab titles and reasons in a polite live status, and
never touches tabs of other windows or profiles.

| Control | Rows | What it does |
| --- | --- | --- |
| **Put to sleep** | Tabs with a process | Discards the row's tabs through Chromium's tab lifecycle, the same mechanism as Memory Saver. The tab keeps its title, history and position, frees its memory and reloads when you switch to it. `document.wasDiscarded` is true after that reload. |
| **Wake up** | Tabs without a process | Loads a sleeping or not-yet-loaded tab again without switching to it. A crashed tab reloads like the crash page's **Reload**, asking before it resubmits form data. |
| **End process** | Tabs with a process | Terminates the renderer process. Its tabs show Chromium's crash page and are marked **Stopped**. |
| **Pause** | Tabs with a process | Freezes the row's background tabs; see [Pause and resume](#pause-and-resume). |
| **Resume** | Tabs with a process | Removes the pause from the row's paused tabs. |

**Put to sleep** uses Chromium's own urgent-discard protections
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
instead). It also refuses when the process shows the page itself, and when the process runs anything outside this window's tabs:
another window's or profile's tab, an extension, DevTools, a guest view or a shared
worker. Only the row's page-owned dedicated workers and restartable service workers may
share it. Those other users are not named. Browser, GPU and utility processes cannot be
ended or put to sleep here. Chromium's Task Manager keeps its own, unfiltered
**End process**.

These controls change no saved setting and send nothing off the device.

### Pause and resume

**Pause** asks Chromium's freezing policy to freeze each background tab in the row. A frozen
page runs no scripts, timers or network work, but keeps its page, scroll position and form
input in memory; nothing is reloaded. The row shows **Paused** once Chromium has
frozen it.

Chromium decides when freezing is safe. It keeps a paused tab running, shown as
**Pausing soon**, while the page:

- was shown in the last few minutes;
- plays audio, uses the camera or microphone, or captures or shares a screen;
- is connected to a USB, Bluetooth, HID or serial device, or has a real-time (WebRTC)
  connection;
- holds a Web Lock or IndexedDB lock, is still loading, may show notifications, or is kept
  active by a setting or a browser page;
- shares scripting with another page that keeps running.

The reasons are shown after you choose **Pause**. It freezes the tab once none of these apply. The selected tab and any visible tab cannot be
paused. Selecting a paused tab resumes it for good; **Resume** does the same without selecting
it. Pauses last until then, the tab closes or the browser quits; they are not saved.

### Background tab memory limit

**Most memory for a background tab** is **Off** by default. It is a per-profile, unsynced setting
(`stainless.resources.background_tab_memory_limit_mb`) with the choices 512 MB, 1 GB, 2 GB and
4 GB. Private windows show their profile's limit and follow it, but cannot change it.

While a limit is set, the browser samples renderer memory footprints every 10 seconds, even
with the page closed. When a renderer of this profile, or of its private windows, uses more
than the limit, it puts that renderer's tabs to sleep only if every page in the renderer is a
background tab that **Put to sleep** would allow: no selected or visible tab, no possible
unsaved input, media, capture, devices, PDF, DevTools, pinning or keep-active setting, and
nothing outside a tab such as an extension. Otherwise it keeps the renderer running. The page
shows the last decision with the measured footprint and, when it kept the tabs running, why.
It names only tabs that are still open in its own window and counts the others as "tabs in
other windows"; the limiter keeps no titles, so closed or private tabs are never named. Sleeping tabs reload when selected, as with **Put to sleep**.

With the limit off, nothing is sampled and no tab is put to sleep for its memory. Limits use
Chromium's approximate process footprint, so a renderer shared by several tabs is judged as a
whole. Turning the limit off clears the last decision.

### Automatic tab sleep

**Put unused tabs to sleep after** puts a background tab to sleep once it has been hidden for the
chosen time: 5, 15 or 30 minutes, 1 hour (the default), 2 hours, 4 hours or **Never**. It is a
per-profile, unsynced setting (`stainless.resources.tab_sleep_minutes`). Private windows show
their profile's choice and follow it, but cannot change it.

This is the same sleep as **Put to sleep**: the tab stays in the tab strip with its
title, address and history, its renderer is released, and it reloads when selected. Once a
minute the browser looks for tabs of the profile that have been hidden for the whole time and
sleeps only those that **Put to sleep** would allow. A tab keeps running while it is selected
or visible, pinned, playing or capturing media, connected to a device, showing a PDF, open in
DevTools, set to keep active, or holding possible unsaved input (a form field, a
"Leave site?" handler). Nothing is sampled or measured for this; only the time since the tab
was last shown counts.

Playing media always keeps a tab awake: a video that is playing, any sound, sound that stopped
less than a minute ago, and picture-in-picture. This also applies to **Put to sleep**, **End
process** and the memory limit. Chromium itself pauses a muted video, or one without a sound
track, when its tab is hidden, so that video counts as paused, not playing.

A page can also hold work that it neither saves nor reports, such as a drawing. So a tab you
clicked or typed in since it loaded is **paused** instead, as with **Pause**: its page stays in memory
as it is and continues when you select the tab. This frees less memory. Tabs you only looked at or
scrolled are put to sleep.

A sleeping tab can still lose a scroll position or the position of a paused video. The memory this frees is measured in the
[benchmark](benchmarks.md#tab-sleep).

## Use per space

Each open [space](spaces.md) of the profile has a card with its number of tabs and the memory
and CPU of their renderers. A renderer that spaces share counts in full in each of them, so the cards
can add up to more than the total. If one renderer of a space is not measured yet, the card says **Measuring**
instead of showing a number that is too low. Tabs of other profiles, and of private windows, are not
part of it.

## Keyboard and VoiceOver

The rows are one group of radio buttons: Tab goes to the chosen row, the arrow keys choose another one, and the next Tab
goes to its buttons. Results and the last decision of the memory limit are announced. If the row with the focus
disappears, the focus moves to the list. Bars and icons repeat what the text says. Nobody has checked the page with
VoiceOver yet.

Chromium's own **Task Manager** is still there and unchanged. It covers the whole browser and does not hide other
windows or profiles.

## Checks

- `./tools/stainless smoke` opens the page in a built browser, waits for real numbers and tries the actions.
- `StainlessUsage*` and `StainlessResourceControls*` in `stainless_command_palette_tests` cover shared processes, network
  rates, hidden windows and profiles, moved tabs, every refusal, sleep, wake, pause, end, the memory limit and
  automatic sleep. They open windows, so run them only in an
  [isolated macOS session](build-macos.md#native-macos-gui-test-isolation). Since the move from a window to a page
  they compile but have not been run.
- The memory that sleeping frees is measured in the [benchmark](benchmarks.md#tab-sleep).
