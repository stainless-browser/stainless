# Resource benchmark: Stainless and Google Chrome

*One measured run on one Mac, 2026-12-11.* Treat these numbers as a snapshot, not a
guarantee: live sites change daily, and the gaps that matter here are small.

This page compares the published Stainless preview with Chrome for Testing built from almost
the same Chromium, and with the retail Google Chrome that was installed on the same Mac. The
harness is [`tools/browser_benchmark.py`](../tools/browser_benchmark.py); its compact results
are in [`benchmarks/results-2026-12-11.json`](benchmarks/results-2026-12-11.json).

## Summary

Lower is better for every metric. Percentages compare medians of three runs with Chrome for
Testing, the closest Chromium build.

| Metric | 1 tab | 10 tabs | 20 tabs |
| --- | --- | --- | --- |
| Memory footprint, idle mean | **-22%** (507 vs 653 MiB) | **-16%** (2,247 vs 2,677 MiB) | **-19%** (2,886 vs 3,546 MiB) |
| Processes | 8 vs 12 | 30 vs 33 | 42 vs 45 |
| Load-phase CPU | within noise (1.7 vs 2.1 s) | **+15%** (31.4 vs 27.2 s) | **+14%** (43.2 vs 38.0 s) |
| Idle CPU, % of one core | **3.6% vs 0.9%** | within noise (25.5% vs 20.7%) | **14.6% vs 4.4%** |
| Page timings (TTFB, FCP, DOMContentLoaded, load) | within noise | within noise | within noise |
| Startup to DevTools ready | 0.26 vs 0.33 s | within noise | within noise |

- **Memory is the one clear, repeatable result.** Stainless used 16% to 22% less
  `phys_footprint` than Chrome for Testing in every run of every scenario, and the min-max
  ranges never overlap. It also used 7% to 17% less than retail Google Chrome 158.
- **Stainless starts fewer processes.** It never started Chromium's CDM service broker (the
  content decryption module host) in any run, and with one tab it also had no audio or video
  capture utility. Retail Chrome additionally runs a `MacNotificationProvider` utility.
- **CPU is not better, and may be worse.** Stainless spent 14% to 15% more CPU loading 10 and
  20 tabs, with ranges that do not overlap. Its idle CPU was higher with 1 and 20 tabs
  (ranges do not overlap) and similar with 10 tabs. A per-process breakdown puts almost all of the idle difference in **renderer**
  processes, meaning page JavaScript, not the browser, GPU or network processes. A likely
  but unproven cause is that sites serve different scripts to the `Stainless/159` user agent
  token ([site compatibility](site-compatibility.md)). This needs a follow-up run with
  identical user agents before drawing conclusions.
- **Page load speed is the same.** Median TTFB, FCP, DOMContentLoaded and load times differ
  by a few percent in both directions, well inside the run-to-run ranges.
- **Background tabs can give most of that memory back.** A later run measures
  [automatic tab sleep](#tab-sleep): with 19 of 20 tabs asleep the browser used 410 MiB, 86%
  less than Google Chrome with the same tabs.

## Tab sleep

*Measured 2026-12-12 on the same Mac, source builds, not the published preview.* Results are
in [`benchmarks/results-2026-12-12-tab-sleep.json`](benchmarks/results-2026-12-12-tab-sleep.json).

[Automatic tab sleep](resource-overview.md#automatic-tab-sleep) acts on time, so the 45 s
window above cannot show it. This run opens the same 20 tabs, releases DevTools from each tab
once it loaded (an attached DevTools session keeps a tab awake) and samples for 7 minutes. One
tab stays visible; 19 are background tabs. Four rows, three runs each:

- **Stainless main**: the 51-patch source build.
- **Stainless PR**: the same build with patch 0052 and its default, sleep after 1 hour.
  Nothing sleeps inside 7 minutes, so this row checks that the patch costs nothing.
- **Stainless PR, sleep 5 min**: the same app with `tab_sleep_minutes` set to 5.
- **Google Chrome**: retail 158.0.8127.108 with its defaults. Its Memory Saver is off by
  default and works in hours, so it does nothing here either.

Medians of three runs, with the range. The last column compares with Google Chrome.

| Metric | Stainless main | Stainless PR | Stainless PR, sleep 5 min | Google Chrome | Sleep 5 min vs Google Chrome |
| --- | --- | --- | --- | --- | --- |
| Memory 30 s after loading (MiB) | 2,808 [2,787 to 2,838] | 2,776 [2,732 to 2,792] | 2,820 [2,792 to 2,827] | 3,041 [3,001 to 3,686] | -7% |
| Memory 120 s after loading (MiB) | 2,719 [2,693 to 2,784] | 2,693 [2,688 to 2,713] | 2,716 [2,705 to 2,758] | 2,948 [2,922 to 3,545] | -8% |
| Memory 300 s after loading (MiB) | 2,634 [2,629 to 2,671] | 2,613 [2,607 to 2,631] | 2,643 [2,600 to 2,672] | 2,850 [2,844 to 3,506] | -7% |
| **Memory 420 s after loading (MiB)** | 2,635 [2,622 to 2,672] | 2,612 [2,601 to 2,657] | **410 [395 to 444]** | 2,843 [2,841 to 3,441] | **-86%** |
| Processes at the end | 42 | 42 | 10 | 44 | |
| Idle CPU, % of one core | 4.0 [3.1 to 4.5] | 4.3 [3.5 to 4.7] | 3.8 [3.0 to 3.8] | 4.0 [3.8 to 59.1] | within noise |
| Load-phase CPU (s) | 44.1 [43.2 to 45.5] | 42.4 [41.9 to 43.3] | 43.1 [42.7 to 44.4] | 42.9 [41.6 to 43.3] | within noise |
| Load-phase wall time (s) | 52.7 [51.6 to 53.5] | 52.9 [51.4 to 54.8] | 52.7 [50.9 to 55.0] | 51.7 [49.5 to 69.2] | within noise |
| FCP median (ms) | 396 [368 to 444] | 404 [398 to 448] | 420 [412 to 436] | 414 [408 to 456] | within noise |
| Load event median (ms) | 771 [699 to 777] | 819 [693 to 869] | 821 [772 to 867] | 770 [734 to 831] | within noise |

Memory is the summed `phys_footprint` of the whole process tree, as in the rest of this page.

- **Sleeping the 19 background tabs freed 84% of the browser's memory**: 2,643 MiB before,
  410 MiB after, in all three runs. All 19 slept each time, their renderers exited and the
  tabs stayed in the tab strip.
- **With the default of 1 hour, a 7-minute run is unchanged**, as expected. The same drop
  happens once background tabs have been hidden for the chosen time; this run only shortens
  the wait. Stainless main and the PR build stay 7% to 8% below Google Chrome throughout.
- **Loading is no slower.** CPU, wall time and page timings overlap across all four rows.
- **What it costs:** a sleeping tab reloads when selected, which takes network and CPU then,
  and loses page state the site does not save. Tabs with playing media, unsaved input and the
  other [protected states](resource-overview.md#automatic-tab-sleep) do not sleep. None of
  the 19 benchmark pages was protected; real sessions will keep some tabs awake.

Other ways to trim memory without sleeping tabs were tried and left out because they did not
pay for themselves on this workload. Each is a single 20-tab run against the same build
without it:

| Tried | Memory late in the run | Cost seen |
| --- | --- | --- |
| Freeze every background tab (`InfiniteTabsFreezing`) | no change (2,654 vs 2,662 MiB) | can stall background network work |
| Freeze, plus purge frozen renderers (`MemoryPurgeOnFreeze`) | -7% (2,480 vs 2,662 MiB) | idle CPU 7.5% vs 5.0% |
| V8 `--optimize-for-size` | -1% (2,580 vs 2,616 MiB) | not measured; trades JavaScript speed for size |
| Purge background renderers after 20 to 40 s instead of 1 to 4 minutes | no lasting gain (2,662 vs 2,616 MiB) | earlier purge work |
| Purge after 30 to 60 s and again every 5 minutes, built into the browser | within noise (2,594 vs 2,628 MiB) | idle CPU 4.2% vs 2.8%, load CPU +13% |

Renderers hold about 85% of the footprint with 20 tabs (2,265 of 2,662 MiB), so trimming
live renderers moves a few percent while releasing idle ones moves most of it.

Notes for this run: the main and Google Chrome rows were measured in one session and the two
PR rows in a second session right after it, with the same sites and settings, because the PR
build gained its media check in between. One Google Chrome run was an outlier (one tab failed
to load, 12 tabs reported visible, 59% idle CPU); medians absorb it and the ranges show it.

To reproduce, add the options below to the [commands](#reproduce) and use
`--baseline "Google Chrome"`:

```sh
python3 tools/browser_benchmark.py \
  --browser "Stainless main=$SCRATCH/browsers/Stainless-main.app" \
  --browser "Stainless PR=$SCRATCH/browsers/Stainless-pr.app" \
  --browser "Stainless PR, sleep 5 min=$SCRATCH/browsers/Stainless-pr.app" \
  --browser "Google Chrome=$SCRATCH/browsers/GoogleChrome.app" \
  --browser-prefs 'Stainless PR, sleep 5 min={"stainless":{"resources":{"tab_sleep_minutes":5}}}' \
  --tabs 20 --runs 3 --detach --sample-seconds 420 --checkpoints 30,120,300,420 \
  --work-dir "$SCRATCH/bench"
```

## What was measured

Each run launches one browser with a new, empty `--user-data-dir`, waits for the DevTools
endpoint, then opens N tabs **one after another** with `Target.createTarget`. For each tab it
waits until `document.readyState` is `complete` and the load event has ended (45 s limit),
gives first-contentful-paint up to 5 more seconds, then reads:

| Metric | Source |
| --- | --- |
| TTFB | `performance.getEntriesByType('navigation')[0].responseStart` |
| DOMContentLoaded, load | `domContentLoadedEventEnd`, `loadEventEnd` of the same entry |
| FCP | the `first-contentful-paint` paint entry |

All four are milliseconds since that tab's navigation start. The table reports the median
across tabs of a run, then the median of the three runs.

Resources cover the **whole browser process tree**: the browser process, its descendants
(GPU, network, storage and other utilities, renderers) and anything in its process group.
For each process the harness reads `proc_pid_rusage` from libproc:

| Metric | How |
| --- | --- |
| Memory footprint | Sum of `ri_phys_footprint`, the number Activity Monitor calls Memory. Sampled every second for 30 s after all tabs loaded and a 15 s settle; mean and peak. |
| RSS sum | Sum of `ri_resident_size` over the same samples. Shared pages are counted once per process, so this overstates real use; it is kept for comparison with `ps`. |
| Idle CPU | Cumulative user and system CPU time at the end of the 30 s window minus the start, divided by wall time. 100% is one core. |
| Load-phase CPU | The same difference from just before the first tab opens until the last tab finishes. A 0.5 s background sampler keeps the last value of processes that exit during loading. |
| Processes | Median process count during the idle window. |
| Startup | Process launch until `/json/version` answers on the DevTools port. |

Memory figures are MiB (1,048,576 bytes). CPU time from `proc_pid_rusage` was checked against
Python's `time.process_time()` on this machine.

## Method

- **Repetitions and order:** 3 runs per browser for 1, 10 and 20 tabs, 27 runs in total.
  Browsers were interleaved, and the first browser rotated each repetition
  (Stainless first, then Chrome for Testing first, then Google Chrome first) to spread
  network and thermal drift.
- **Cold profile, warm binary:** every run used a new profile that was deleted afterwards.
  Each browser was launched once, unrecorded, before measuring, so the first measured startup
  was not slowed by the OS's first-launch checks of a freshly copied app.
- **Same flags for every browser**, nothing else added:

  ```text
  --headless=new --no-first-run --no-default-browser-check --disable-sync
  --password-store=basic --use-mock-keychain --window-size=1440,900
  --remote-debugging-port=<free port> --user-data-dir=<new empty directory>
  ```

- **Apps:** each browser ran from a copy in a scratch folder (an APFS clone of the installed
  app, or Chrome for Testing unzipped into its own folder), never the installed app or a real
  profile.
- **Total runtime:** 36 minutes 29 seconds for the 27 runs, 2026-12-11 16:55 to 17:31 CET.

## Environment

| | |
| --- | --- |
| Mac | Apple M5 Max, 18 cores, 128 GB memory |
| macOS | 27.2.1 (26B131) |
| Network | Residential connection, shared with normal use |
| Stainless | **0.1.0-preview.11**, build 11, Chromium **159.0.8154.34** (`StainlessVersion` and `CFBundleShortVersionString`) |
| Chrome for Testing | **159.0.8154.33**, mac-arm64, from the official [known good versions](https://googlechromelabs.github.io/chrome-for-testing/known-good-versions-with-downloads.json) list. 159.0.8154.34 is not published there; .33 is the closest build. |
| Google Chrome | **158.0.8127.108**, the retail build installed on the Mac. One Chromium milestone older. |
| Mode | `--headless=new` for all three |
| Harness | Python 3.15.2, standard library only |

## Sites

Twenty sites were drawn once, with seed `20261211`, from a pool of 50 public pages that need
no login (news, reference, developer docs, shopping and video landing pages, listed in the
harness). Every browser opened the same list in the same order; the 1-tab scenario uses the
first site and the 10-tab scenario the first ten.

| # | Site | # | Site |
| --- | --- | --- | --- |
| 1 | `https://www.spotify.com/us/` | 11 | `https://www.walmart.com/` |
| 2 | `https://www.youtube.com/` | 12 | `https://www.w3.org/` |
| 3 | `https://www.reddit.com/` | 13 | `https://www.mozilla.org/en-US/` |
| 4 | `https://www.npr.org/` | 14 | `https://medium.com/` |
| 5 | `https://www.nationalgeographic.com/` | 15 | `https://kubernetes.io/` |
| 6 | `https://www.target.com/` | 16 | `https://www.weather.com/` |
| 7 | `https://gitlab.com/` | 17 | `https://www.bloomberg.com/` |
| 8 | `https://www.bestbuy.com/` | 18 | `https://www.netflix.com/` |
| 9 | `https://www.amazon.com/` | 19 | `https://www.booking.com/` |
| 10 | `https://www.microsoft.com/en-us/` | 20 | `https://www.bbc.com/` |

No tab timed out or failed in any run. Best Buy reached its load event after about 29 s in
every browser, which dominates the 10-tab load-phase wall time. One retail Chrome 20-tab
run took 71.8 s to load instead of about 52 s; its median is unaffected.

## Results

Each cell is the median of three runs, with the min-max range in brackets. The last two
columns compare medians with Chrome for Testing. Treat any difference whose ranges overlap
as noise.

### 1 tab

| Metric | Stainless | Chrome for Testing | Google Chrome | Stainless vs Chrome for Testing | Google Chrome vs Chrome for Testing |
| --- | --- | --- | --- | --- | --- |
| Memory, phys_footprint mean (MiB) | 506.8 [497.4 to 520.3] | 653.2 [647.9 to 664.7] | 607.7 [601.1 to 616.8] | -22.4% | -7.0% |
| Memory, phys_footprint peak (MiB) | 605 [590.4 to 609.5] | 717.5 [711.3 to 719.5] | 745.9 [730.3 to 748] | -15.7% | +4.0% |
| Memory, RSS sum mean (MiB) | 1433.7 [1432.4 to 1440] | 1935.8 [1933.5 to 1944.2] | 1611.9 [1610.1 to 1620.6] | -25.9% | -16.7% |
| Idle CPU (% of one core) | 3.63 [3.3 to 3.77] | 0.94 [0.67 to 1.8] | 2.22 [2.18 to 2.73] | +286.2% | +136.2% |
| Load-phase CPU (s) | 1.68 [1.609 to 2.384] | 2.12 [2.016 to 2.291] | 3.24 [2.078 to 3.341] | -20.8% | +52.8% |
| Load-phase wall time (s) | 1.42 [1.333 to 3.435] | 1.95 [1.368 to 2.693] | 1.35 [1.139 to 1.566] | -27.2% | -30.8% |
| TTFB median (ms) | 413.9 [254.2 to 618.9] | 266.9 [255.7 to 559.6] | 262.2 [247.6 to 265.7] | +55.1% | -1.8% |
| FCP median (ms) | 1272 [1080 to 2356] | 1728 [908 to 1860] | 1040 [916 to 1092] | -26.4% | -39.8% |
| DOMContentLoaded median (ms) | 721.8 [587.2 to 1471.6] | 648.8 [644.7 to 1360.8] | 599.8 [596.7 to 629.8] | +11.3% | -7.6% |
| Load event median (ms) | 1117.4 [870.6 to 3301.5] | 1108.7 [947.3 to 2505.4] | 1156.8 [898.3 to 1290.7] | +0.8% | +4.3% |
| Processes | 8 [8 to 8] | 12 [12 to 12] | 12 [12 to 12] | -33.3% | +0.0% |
| Startup to CDP ready (s) | 0.26 [0.246 to 0.297] | 0.33 [0.31 to 0.365] | 0.34 [0.318 to 0.617] | -21.2% | +3.0% |

### 10 tabs

| Metric | Stainless | Chrome for Testing | Google Chrome | Stainless vs Chrome for Testing | Google Chrome vs Chrome for Testing |
| --- | --- | --- | --- | --- | --- |
| Memory, phys_footprint mean (MiB) | 2247.3 [2229 to 2271.7] | 2676.5 [2384.4 to 2694.9] | 2465.9 [2439.7 to 2481.7] | -16.0% | -7.9% |
| Memory, phys_footprint peak (MiB) | 2377.3 [2368.3 to 2425.7] | 2796.6 [2524.2 to 2810.4] | 2590.1 [2574.9 to 2621.1] | -15.0% | -7.4% |
| Memory, RSS sum mean (MiB) | 5755.7 [5742.4 to 5758.4] | 7116.3 [6428 to 7154] | 5756.6 [5714.1 to 5781.1] | -19.1% | -19.1% |
| Idle CPU (% of one core) | 25.48 [18.8 to 25.5] | 20.69 [20.28 to 25.09] | 28.97 [20.63 to 32.56] | +23.2% | +40.0% |
| Load-phase CPU (s) | 31.36 [29.374 to 32.253] | 27.21 [23.799 to 27.652] | 30.06 [28.437 to 30.863] | +15.3% | +10.5% |
| Load-phase wall time (s) | 43.7 [42.841 to 46.238] | 41.98 [40.901 to 43.392] | 43.7 [41.839 to 44.947] | +4.1% | +4.1% |
| TTFB median (ms) | 259.8 [254 to 290.2] | 282.4 [234.5 to 354.7] | 259.9 [227.8 to 330] | -8.0% | -8.0% |
| FCP median (ms) | 798 [774 to 806] | 786 [766 to 814] | 818 [740 to 854] | +1.5% | +4.1% |
| DOMContentLoaded median (ms) | 814 [784.6 to 855.4] | 773 [613.3 to 912] | 752.6 [698.8 to 805.8] | +5.3% | -2.6% |
| Load event median (ms) | 1361.5 [1147 to 1468.5] | 1229.3 [1069.8 to 1337.8] | 1338.3 [1162 to 1406.2] | +10.8% | +8.9% |
| Processes | 30 [30 to 30] | 33 [32 to 33] | 34 [34 to 34] | -9.1% | +3.0% |
| Startup to CDP ready (s) | 0.35 [0.333 to 0.493] | 0.33 [0.321 to 0.353] | 0.33 [0.32 to 0.339] | +6.1% | +0.0% |

### 20 tabs

| Metric | Stainless | Chrome for Testing | Google Chrome | Stainless vs Chrome for Testing | Google Chrome vs Chrome for Testing |
| --- | --- | --- | --- | --- | --- |
| Memory, phys_footprint mean (MiB) | 2885.6 [2868 to 2908.7] | 3545.9 [3493.7 to 3549.4] | 3112.2 [3096.9 to 3130.8] | -18.6% | -12.2% |
| Memory, phys_footprint peak (MiB) | 3385.5 [3372.2 to 3392.2] | 3900 [3880.5 to 3925.5] | 3606.4 [3350 to 3613] | -13.2% | -7.5% |
| Memory, RSS sum mean (MiB) | 8406.5 [8355 to 8432.2] | 10556.2 [10436.2 to 10609.4] | 8220.7 [8192.8 to 8244.9] | -20.4% | -22.1% |
| Idle CPU (% of one core) | 14.61 [11.31 to 16.42] | 4.39 [3.61 to 4.64] | 10.35 [7.98 to 11.25] | +232.8% | +135.8% |
| Load-phase CPU (s) | 43.24 [42.379 to 43.956] | 38 [37.458 to 39.818] | 41.13 [40.886 to 42.936] | +13.8% | +8.2% |
| Load-phase wall time (s) | 52.53 [52.046 to 55.027] | 51.06 [50.563 to 51.545] | 51.74 [51.39 to 71.825] | +2.9% | +1.3% |
| TTFB median (ms) | 202.2 [188.5 to 203.8] | 204 [201 to 222.1] | 215.6 [175 to 218.3] | -0.9% | +5.7% |
| FCP median (ms) | 408 [392 to 482] | 404 [378 to 442] | 418 [406 to 466] | +1.0% | +3.5% |
| DOMContentLoaded median (ms) | 539.5 [458.1 to 581.4] | 550.9 [507.6 to 567.8] | 503.7 [459.9 to 556.7] | -2.1% | -8.6% |
| Load event median (ms) | 788.9 [714.6 to 798.4] | 813 [721.7 to 887.2] | 833 [756.6 to 882.8] | -3.0% | +2.5% |
| Processes | 42 [42 to 42] | 45 [45 to 45] | 45 [45 to 45] | -6.7% | +0.0% |
| Startup to CDP ready (s) | 0.33 [0.26 to 0.337] | 0.33 [0.309 to 0.34] | 0.34 [0.321 to 0.355] | +0.0% | +3.0% |

### Where the idle CPU goes

A separate single diagnostic run per browser (not part of the tables) split idle CPU by
process type over the same 30 s window:

| Process type | Stainless, 1 tab | Chrome for Testing, 1 tab | Stainless, 20 tabs | Chrome for Testing, 20 tabs |
| --- | --- | --- | --- | --- |
| Renderers | 2.8% | 0.6% | 13.5% | 4.3% |
| Browser | 0.8% | 0.3% | 0.5% | 0.3% |
| Network service | 0.2% | 0.1% | 0.4% | 0.3% |
| GPU | 0.1% | 0.0% | 0.3% | 0.1% |
| Everything else | 0.0% | 0.0% | 0.0% | 0.0% |

The browser-owned processes stay under 1.5% of one core in both browsers. The gap is page
work inside renderers.

## Limitations

- **Headless, not the real UI.** `--headless=new` runs the full browser without a visible
  window, toolbar or tab strip, so UI memory, compositing and display-linked rendering are
  not measured. Real windowed use will cost more in both browsers.
- **Live sites and a shared network.** Pages, ads and experiments change between runs and
  between browsers. Interleaving and three repetitions reduce but do not remove this; TTFB
  in particular mostly measures the network and CDNs.
- **Different content per browser.** Stainless sends a `Stainless/159` user agent token and
  client hints, and has no Google services, so sites can serve it different scripts or ads.
  Stainless does not block ads or trackers. Its on-by-default
  [threat lists](threat-protection.md) block only known phishing and malware domains, and a
  new profile downloads those lists in the background, which the 1-tab runs may include.
- **Chrome for Testing is not retail Chrome.** It omits Google's updater, field trials
  and some branded services. The retail Chrome 158 row is one milestone older, so differences
  there mix browser and Chromium changes.
- **One machine, three runs.** Results on other Macs, memory sizes or macOS versions may
  differ. Three runs give a median and a range, not a statistical significance test.
- **Process-tree accounting.** Memory sums every process in the tree. CPU time of a process
  that exits between 0.5 s load samples is lost; renderers rarely exit during a run.
- **Shared Crashpad settings.** Stainless and Chrome for Testing wrote their Crashpad
  `settings.dat` under `~/Library/Application Support/<product>` despite the disposable
  profile.
- **Retail Chrome re-registers with Google's updater.** On launch, a copied retail Google
  Chrome registers its own path with the user's GoogleUpdater, replacing the path of the
  installed Chrome. Chrome for Testing and Stainless do not do this. See the warning in
  [Reproduce](#reproduce).

## Reproduce

Copy the apps to a scratch folder first, then run from the repository root. The harness
needs only Python 3 on macOS. It writes raw JSON with every sample, deletes each profile
after its run and stops every browser process it started, including on Ctrl-C.

```sh
SCRATCH=/tmp/browser-bench
mkdir -p "$SCRATCH/browsers/cft"
cp -cR /Applications/Stainless.app "$SCRATCH/browsers/Stainless.app"
curl -fL -o "$SCRATCH/cft.zip" \
  https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.33/mac-arm64/chrome-mac-arm64.zip
ditto -x -k "$SCRATCH/cft.zip" "$SCRATCH/browsers/cft"
cp -cR "/Applications/Google Chrome.app" "$SCRATCH/browsers/GoogleChrome.app"   # optional, see below

python3 tools/browser_benchmark.py \
  --browser "Stainless=$SCRATCH/browsers/Stainless.app" \
  --browser "Chrome for Testing=$SCRATCH/browsers/cft/chrome-mac-arm64/Google Chrome for Testing.app" \
  --browser "Google Chrome=$SCRATCH/browsers/GoogleChrome.app" \
  --tabs 1,10,20 --runs 3 --work-dir "$SCRATCH/bench"

python3 tools/browser_benchmark.py --summarize "$SCRATCH"/bench/results-*.json \
  --baseline "Chrome for Testing" --compact-out docs/benchmarks/results-YYYY-MM-DD.json
```

> [!WARNING]
> The optional retail Google Chrome copy re-registers itself with GoogleUpdater, so
> `~/Library/Application Support/Google/GoogleUpdater/prefs.json` points Chrome's `ecp` and
> `pv_path` at the copy. After the run, quit and reopen the installed Google Chrome so it
> registers `/Applications/Google Chrome.app` again, then check with
> `grep -o '"ecp": *"[^"]*"' ~/Library/Application\ Support/Google/GoogleUpdater/prefs.json`.
> Leave out the retail row if you do not want to touch the updater.

The defaults match this page: seed `20261211`, 20 sites, 45 s per-tab timeout, 15 s settle,
30 s idle window and one warm-up launch per browser. `--help` lists every option. For a quick
check use `--tabs 1 --runs 1`. Close other heavy apps during a run, and do not run it while a
GUI test is using the desktop.
