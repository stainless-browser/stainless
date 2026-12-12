#!/usr/bin/env python3
"""Reproducible macOS browser resource benchmark over the Chrome DevTools Protocol.

Launches each browser under test headless (``--headless=new``) with a fresh,
disposable ``--user-data-dir``, opens N tabs from a fixed, seeded site list one
after another with ``Target.createTarget`` and records, per run:

* per-tab navigation timing (TTFB/responseStart, DOMContentLoaded end, load end,
  first-contentful-paint) read from the page's Performance API;
* load-phase CPU seconds of the whole browser process tree;
* after a settle period, 1 s samples over an idle window of summed RSS and
  ``phys_footprint`` (via ``proc_pid_rusage``), process count and idle CPU%;
* browser startup time (launch to CDP ready).

Runs are interleaved across browsers. Every launched process group is killed on
every exit path. Python 3 standard library only; macOS only (libproc via ctypes).

Example::

    python3 tools/browser_benchmark.py \\
        --browser Stainless=/path/Stainless.app \\
        --browser "Chrome for Testing=/path/Google Chrome for Testing.app" \\
        --tabs 1,10,20 --runs 3 --work-dir /tmp/bench

    python3 tools/browser_benchmark.py --summarize results.json \\
        --baseline "Chrome for Testing" --compact-out summary.json

A time-based feature such as tab sleep needs a longer window and tabs that are
not held awake by DevTools. ``--detach`` releases each tab after it loaded,
``--checkpoints`` reports the footprint at fixed times, and ``--browser-flags``
or ``--browser-prefs`` give one label its own flags or profile settings, so
the same app can run twice with different settings::

    python3 tools/browser_benchmark.py \\
        --browser "Default=/path/Stainless.app" \\
        --browser "Sleep 5 min=/path/Stainless.app" \\
        --browser-prefs 'Sleep 5 min={"stainless":{"resources":{"tab_sleep_minutes":5}}}' \\
        --tabs 20 --detach --sample-seconds 420 --checkpoints 30,120,300,420
"""

import argparse
import base64
import ctypes
import json
import os
import platform
import plistlib
import random
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.request

SITE_POOL = [
    "https://www.wikipedia.org/", "https://en.wikipedia.org/wiki/Web_browser",
    "https://github.com/", "https://developer.mozilla.org/en-US/",
    "https://www.bbc.com/", "https://www.nytimes.com/", "https://www.reddit.com/",
    "https://stackoverflow.com/questions", "https://www.amazon.com/",
    "https://www.youtube.com/", "https://edition.cnn.com/", "https://www.theguardian.com/international",
    "https://www.apple.com/", "https://www.microsoft.com/en-us/", "https://www.ebay.com/",
    "https://www.imdb.com/", "https://www.reuters.com/", "https://www.washingtonpost.com/",
    "https://www.npr.org/", "https://www.aljazeera.com/", "https://www.espn.com/",
    "https://www.weather.com/", "https://www.booking.com/", "https://www.etsy.com/",
    "https://www.ikea.com/us/en/", "https://www.target.com/", "https://www.bestbuy.com/",
    "https://www.walmart.com/", "https://www.twitch.tv/", "https://vimeo.com/",
    "https://www.spotify.com/us/", "https://www.netflix.com/", "https://docs.python.org/3/",
    "https://nodejs.org/en", "https://www.rust-lang.org/", "https://go.dev/",
    "https://react.dev/", "https://kubernetes.io/", "https://www.w3.org/",
    "https://news.ycombinator.com/", "https://gitlab.com/", "https://www.npmjs.com/",
    "https://pypi.org/", "https://www.mozilla.org/en-US/", "https://www.cloudflare.com/",
    "https://www.nasa.gov/", "https://www.nationalgeographic.com/", "https://www.forbes.com/",
    "https://www.bloomberg.com/", "https://medium.com/",
]

COMMON_FLAGS = [
    "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-sync",
    "--password-store=basic", "--use-mock-keychain", "--window-size=1440,900",
]

PAGE_METRICS_JS = """(() => {
  const n = performance.getEntriesByType('navigation')[0];
  const fcp = performance.getEntriesByType('paint').find(e => e.name === 'first-contentful-paint');
  return JSON.stringify({
    href: location.href, readyState: document.readyState,
    ttfb: n ? n.responseStart : null, dcl: n ? n.domContentLoadedEventEnd : null,
    load: n ? n.loadEventEnd : null, fcp: fcp ? fcp.startTime : null,
    transferSize: n ? n.transferSize : null,
  });
})()"""


FCP_GRACE_S = 5.0


class BenchmarkError(Exception):
    pass


# ---------------------------------------------------------------- process stats

class _RusageInfoV2(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [(name, ctypes.c_uint64) for name in (
        "user_time", "system_time", "pkg_idle_wkups", "interrupt_wkups", "pageins",
        "wired_size", "resident_size", "phys_footprint", "proc_start_abstime",
        "proc_exit_abstime", "child_user_time", "child_system_time",
        "child_pkg_idle_wkups", "child_interrupt_wkups", "child_pageins",
        "child_elapsed_abstime", "diskio_bytesread", "diskio_byteswritten")]


class _Timebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


class ProcStats:
    """Per-process CPU time and memory through libproc's proc_pid_rusage."""

    def __init__(self):
        if sys.platform != "darwin":
            raise BenchmarkError("this benchmark requires macOS (libproc)")
        self._libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self._libproc.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        timebase = _Timebase()
        system.mach_timebase_info(ctypes.byref(timebase))
        # ri_user_time/ri_system_time are mach absolute time units on Apple Silicon.
        self._ns_per_tick = timebase.numer / timebase.denom

    def sample(self, pid):
        info = _RusageInfoV2()
        if self._libproc.proc_pid_rusage(pid, 2, ctypes.byref(info)) != 0:
            return None
        cpu_s = (info.user_time + info.system_time) * self._ns_per_tick / 1e9
        return {"cpu_s": cpu_s, "rss": info.resident_size, "footprint": info.phys_footprint}


def list_processes():
    out = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,ppid=,pgid=,command="],
                         capture_output=True, text=True, check=True).stdout
    procs = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) >= 3:
            procs.append((int(parts[0]), int(parts[1]), int(parts[2]),
                          parts[3] if len(parts) > 3 else ""))
    return procs


def browser_tree(root_pid, marker):
    """PIDs of the browser: descendants of root, same process group, or args naming marker."""
    procs = list_processes()
    children = {}
    pids = set()
    for pid, ppid, pgid, command in procs:
        children.setdefault(ppid, []).append(pid)
        if pgid == root_pid or (marker and f"={marker}" in command):
            pids.add(pid)
    stack = [root_pid]
    while stack:
        pid = stack.pop()
        if pid in pids and pid != root_pid:
            continue
        pids.add(pid)
        stack.extend(children.get(pid, []))
    alive = {pid for pid, *_ in procs}
    # Never match this harness or its ancestors, whose arguments may contain the marker.
    parent_of = {pid: ppid for pid, ppid, _, _ in procs}
    own, pid = set(), os.getpid()
    while pid > 1 and pid not in own:
        own.add(pid)
        pid = parent_of.get(pid, 1)
    return (pids & alive) - own


def process_inventory(stats, root_pid, marker):
    """Chromium process type (from --type / --utility-sub-type) and footprint per process."""
    commands = {pid: command for pid, _, _, command in list_processes()}
    inventory = []
    for pid in sorted(browser_tree(root_pid, marker)):
        args = commands.get(pid, "").split()
        kind = next((a.split("=", 1)[1] for a in args if a.startswith("--type=")), "browser")
        sub = next((a.split("=", 1)[1] for a in args if a.startswith("--utility-sub-type=")), None)
        s = stats.sample(pid)
        inventory.append({"pid": pid, "type": kind, "sub_type": sub, "exe": os.path.basename(args[0]) if args else "",
                          "footprint_mb": round(s["footprint"] / 1048576, 1) if s else None})
    return inventory


class TreeSampler:
    """Tracks cumulative CPU per pid so processes that exit mid-window still count."""

    def __init__(self, stats, root_pid, marker):
        self.stats, self.root_pid, self.marker = stats, root_pid, marker
        self.baseline = {}
        self.last = {}

    def start(self):
        """Begin a window: CPU already used by existing processes is the baseline."""
        self.baseline, self.last = {}, {}
        self._snapshot(new_pid_baseline=None)

    def snapshot(self):
        """Sample memory and CPU; processes first seen now started inside the window."""
        return self._snapshot(new_pid_baseline=0.0)

    def _snapshot(self, new_pid_baseline):
        totals = {"rss": 0, "footprint": 0, "count": 0}
        for pid in browser_tree(self.root_pid, self.marker):
            s = self.stats.sample(pid)
            if s is None:
                continue
            base = s["cpu_s"] if new_pid_baseline is None else new_pid_baseline
            self.baseline.setdefault(pid, base)
            self.last[pid] = s["cpu_s"]
            totals["rss"] += s["rss"]
            totals["footprint"] += s["footprint"]
            totals["count"] += 1
        return totals

    def cpu_seconds(self):
        return sum(self.last[pid] - self.baseline.get(pid, 0.0) for pid in self.last)


# ---------------------------------------------------------------- CDP client

class CDP:
    """Minimal WebSocket CDP client (flattened sessions), standard library only."""

    def __init__(self, ws_url, timeout=30):
        host_port, path = ws_url[len("ws://"):].split("/", 1)
        host, port = host_port.rsplit(":", 1)
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET /{path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                           "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise BenchmarkError("CDP WebSocket handshake closed early")
            response += chunk
        header, self._buffer = response.split(b"\r\n\r\n", 1)
        if b" 101 " not in header.split(b"\r\n", 1)[0]:
            raise BenchmarkError(f"CDP WebSocket handshake failed: {header[:200]!r}")
        self.sock.settimeout(None)
        self._next_id = 0
        self._pending = {}
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _recv_exact(self, n):
        while len(self._buffer) < n:
            chunk = self.sock.recv(1 << 16)
            if not chunk:
                raise ConnectionError("CDP socket closed")
            self._buffer += chunk
        data, self._buffer = self._buffer[:n], self._buffer[n:]
        return data

    def _read_frame(self):
        message = b""
        while True:
            b0, b1 = self._recv_exact(2)
            opcode, length = b0 & 0x0F, b1 & 0x7F
            if length == 126:
                length = struct.unpack(">H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if b1 & 0x80 else None
            payload = self._recv_exact(length)
            if mask:
                payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
            if opcode == 8:
                raise ConnectionError("CDP socket closed by browser")
            if opcode == 9:
                self._send_frame(payload, 0xA)
                continue
            if opcode in (0, 1, 2):
                message += payload
                if b0 & 0x80:
                    return message

    def _send_frame(self, payload, opcode=1):
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 1 << 16:
            header += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        masked = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
        with self._send_lock:
            self.sock.sendall(bytes(header) + mask + masked)

    def _read_loop(self):
        try:
            while True:
                msg = json.loads(self._read_frame())
                if "id" in msg:
                    with self._lock:
                        slot = self._pending.get(msg["id"])
                    if slot:
                        slot[1] = msg
                        slot[0].set()
        except (OSError, ConnectionError, ValueError):
            self._closed = True
            with self._lock:
                for slot in self._pending.values():
                    slot[0].set()

    def call(self, method, params=None, session_id=None, timeout=30):
        if self._closed:
            raise BenchmarkError("CDP connection is closed")
        with self._lock:
            self._next_id += 1
            msg_id = self._next_id
            slot = [threading.Event(), None]
            self._pending[msg_id] = slot
        msg = {"id": msg_id, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self._send_frame(json.dumps(msg).encode())
        ok = slot[0].wait(timeout)
        with self._lock:
            self._pending.pop(msg_id, None)
        if not ok:
            raise TimeoutError(f"CDP {method} timed out after {timeout}s")
        if slot[1] is None:
            raise BenchmarkError(f"CDP connection closed during {method}")
        if "error" in slot[1]:
            raise BenchmarkError(f"CDP {method} failed: {slot[1]['error']}")
        return slot[1].get("result", {})

    def close(self):
        self._closed = True
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- browser control

def resolve_executable(path):
    if path.endswith(".app") or os.path.isdir(path):
        with open(os.path.join(path, "Contents", "Info.plist"), "rb") as f:
            info = plistlib.load(f)
        exe = os.path.join(path, "Contents", "MacOS", info["CFBundleExecutable"])
        keys = ("CFBundleShortVersionString", "CFBundleVersion", "CFBundleIdentifier",
                "StainlessVersion", "StainlessBuild", "StainlessChannel")
        meta = {k: info[k] for k in keys if k in info}
    else:
        exe, meta = path, {}
    if not os.access(exe, os.X_OK):
        raise BenchmarkError(f"browser executable not found or not executable: {exe}")
    return exe, meta


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Browser:
    def __init__(self, exe, profile_dir, port, extra_flags=(), prefs=None):
        self.exe, self.profile_dir, self.port = exe, profile_dir, port
        self.flags = COMMON_FLAGS + list(extra_flags) + [f"--remote-debugging-port={port}",
                                                         f"--user-data-dir={profile_dir}"]
        self.prefs = prefs
        self.proc = None
        self.known_pids = set()

    def launch(self, timeout=60):
        os.makedirs(self.profile_dir, exist_ok=False)
        if self.prefs:
            # Seed the new profile's settings before its first launch.
            os.makedirs(os.path.join(self.profile_dir, "Default"))
            with open(os.path.join(self.profile_dir, "Default", "Preferences"), "w") as f:
                json.dump(self.prefs, f)
        log = open(os.path.join(self.profile_dir, "..", os.path.basename(self.profile_dir) + ".log"), "wb")
        t0 = time.monotonic()
        self.proc = subprocess.Popen([self.exe] + self.flags + ["about:blank"], stdout=log,
                                     stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     start_new_session=True)
        log.close()
        deadline = t0 + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise BenchmarkError(f"browser exited during startup with code {self.proc.returncode}"
                                     f" (see {log.name})")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/version", timeout=2) as r:
                    version = json.load(r)
                return time.monotonic() - t0, version
            except OSError:
                time.sleep(0.05)
        raise BenchmarkError(f"CDP not ready within {timeout}s")

    def track(self):
        if self.proc:
            self.known_pids |= browser_tree(self.proc.pid, self.profile_dir)

    def kill(self):
        """Terminate the whole browser tree: SIGTERM, then SIGKILL for anything left."""
        if not self.proc:
            return
        self.track()
        pgid = self.proc.pid
        for sig, wait in ((signal.SIGTERM, 5.0), (signal.SIGKILL, 3.0)):
            try:
                os.killpg(pgid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            for pid in self.known_pids | browser_tree(pgid, self.profile_dir):
                try:
                    os.kill(pid, sig)
                except (ProcessLookupError, PermissionError):
                    pass
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline:
                if self.proc.poll() is not None and not (browser_tree(pgid, self.profile_dir) - {pgid}):
                    return
                time.sleep(0.1)
        if self.proc.poll() is None or browser_tree(pgid, self.profile_dir) - {pgid}:
            print(f"    warning: browser processes may remain for pgid {pgid}", file=sys.stderr)


def wait_for_page(cdp, session_id, timeout):
    deadline = time.monotonic() + timeout
    last = loaded_at = None
    while time.monotonic() < deadline:
        try:
            res = cdp.call("Runtime.evaluate", {"expression": PAGE_METRICS_JS, "returnByValue": True},
                           session_id=session_id, timeout=max(1.0, deadline - time.monotonic()))
            value = res.get("result", {}).get("value")
            if value:
                last = json.loads(value)
                loaded = (last["href"].startswith("http") and last["readyState"] == "complete"
                          and (last["load"] or 0) > 0)
                if loaded:
                    loaded_at = loaded_at or time.monotonic()
                    # FCP can be reported shortly after the load event; give it a short grace.
                    if last["fcp"] is not None or time.monotonic() - loaded_at > FCP_GRACE_S:
                        return last, None
        except (BenchmarkError, TimeoutError) as exc:
            last = last or {"error": str(exc)}
        time.sleep(0.2)
    return last, "loaded" if loaded_at else "timeout"


def open_tabs(cdp, sites, tab_timeout, sampler, stop_event, detach=False):
    tabs = []
    initial = [t["targetId"] for t in cdp.call("Target.getTargets")["targetInfos"] if t["type"] == "page"]
    for index, url in enumerate(sites):
        t0 = time.monotonic()
        entry = {"index": index, "url": url}
        try:
            target_id = cdp.call("Target.createTarget", {"url": url})["targetId"]
            session_id = cdp.call("Target.attachToTarget", {"targetId": target_id, "flatten": True})["sessionId"]
            metrics, status = wait_for_page(cdp, session_id, tab_timeout)
            entry.update(metrics or {})
            entry["status"] = status or "ok"
            entry["target_id"] = target_id
            if detach:
                # An attached DevTools session keeps a tab from sleeping.
                cdp.call("Target.detachFromTarget", {"sessionId": session_id})
        except (BenchmarkError, TimeoutError) as exc:
            entry.update(status="error", error=str(exc))
        entry["harness_load_s"] = round(time.monotonic() - t0, 3)
        tabs.append(entry)
        if index == 0:
            for target_id in initial:
                try:
                    cdp.call("Target.closeTarget", {"targetId": target_id})
                except (BenchmarkError, TimeoutError):
                    pass
        print(f"    tab {index + 1:>2}/{len(sites)} {entry['status']:<7} "
              f"{entry['harness_load_s']:>6.1f}s {url}", flush=True)
    stop_event.set()
    return tabs


def tab_states(cdp, tabs):
    """State of every opened tab after sampling.

    A sleeping tab loses its DevTools target but stays in the tab strip, so it shows up as
    ``target gone`` while ``page targets`` still counts it. A closed tab drops out of both.
    """
    infos = cdp.call("Target.getTargets")["targetInfos"]
    live = {t["targetId"] for t in infos}
    counts = {"page targets": sum(t.get("type") == "page" for t in infos)}
    for tab in tabs:
        state = "target gone"
        if tab.get("target_id") in live:
            try:
                session_id = cdp.call("Target.attachToTarget",
                                      {"targetId": tab["target_id"], "flatten": True})["sessionId"]
                res = cdp.call("Runtime.evaluate", {"expression": "document.visibilityState",
                                                    "returnByValue": True}, session_id=session_id, timeout=3)
                state = res.get("result", {}).get("value") or "unknown"
            except (BenchmarkError, TimeoutError):
                state = "no answer"
        counts[state] = counts.get(state, 0) + 1
    return counts


def run_once(name, exe, sites, args, run_dir):
    port = free_port()
    browser = Browser(exe, run_dir, port, args.extra_flags.get(name, ()), args.extra_prefs.get(name))
    stats = ProcStats()
    result = {"browser": name, "tabs": len(sites), "flags": browser.flags, "port": port}
    cdp = None
    try:
        startup_s, version = browser.launch()
        result.update(startup_s=round(startup_s, 3), version=version)
        cdp = CDP(version["webSocketDebuggerUrl"])
        time.sleep(args.pre_load_wait)
        sampler = TreeSampler(stats, browser.proc.pid, run_dir)
        sampler.start()
        stop = threading.Event()
        load_samples = []

        def load_loop():
            t0 = time.monotonic()
            while not stop.wait(0.5):
                s = sampler.snapshot()
                browser.track()
                load_samples.append({"t": round(time.monotonic() - t0, 2), **s})

        thread = threading.Thread(target=load_loop, daemon=True)
        t_load = time.monotonic()
        thread.start()
        result["tab_results"] = open_tabs(cdp, sites, args.tab_timeout, sampler, stop, args.detach)
        thread.join()
        sampler.snapshot()
        result["load_wall_s"] = round(time.monotonic() - t_load, 3)
        result["load_cpu_s"] = round(sampler.cpu_seconds(), 3)
        result["load_samples"] = load_samples

        time.sleep(args.settle)
        sampler.start()
        t_idle = time.monotonic()
        samples = []
        for i in range(1, args.sample_seconds + 1):
            time.sleep(max(0.0, t_idle + i - time.monotonic()))
            s = sampler.snapshot()
            samples.append({"t": round(time.monotonic() - t_idle, 2), **s})
        idle_wall = time.monotonic() - t_idle
        result["idle_wall_s"] = round(idle_wall, 3)
        result["idle_cpu_s"] = round(sampler.cpu_seconds(), 3)
        result["idle_cpu_pct"] = round(100.0 * sampler.cpu_seconds() / idle_wall, 2)
        result["idle_samples"] = samples
        mb = 1024 * 1024
        result["rss_mb_mean"] = round(statistics.fmean(s["rss"] for s in samples) / mb, 1)
        result["rss_mb_peak"] = round(max(s["rss"] for s in samples) / mb, 1)
        result["footprint_mb_mean"] = round(statistics.fmean(s["footprint"] for s in samples) / mb, 1)
        result["footprint_mb_peak"] = round(max(s["footprint"] for s in samples) / mb, 1)
        result["process_count"] = round(statistics.median(s["count"] for s in samples))
        result["process_inventory"] = process_inventory(stats, browser.proc.pid, run_dir)
        # Footprint at fixed times after the last tab loaded, from the samples above.
        result["checkpoints_mb"] = {
            str(at): round(min(samples, key=lambda s: abs(s["t"] + args.settle - at))["footprint"] / mb, 1)
            for at in args.checkpoint_times}
        if args.detach:
            result["tab_states"] = tab_states(cdp, result["tab_results"])
        result["status"] = "ok"
    except (BenchmarkError, TimeoutError, OSError) as exc:
        result.update(status="error", error=str(exc))
        print(f"    run failed: {exc}", file=sys.stderr, flush=True)
    finally:
        if cdp:
            cdp.close()
        browser.kill()
    return result


# ---------------------------------------------------------------- summary

def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def per_run_aggregate(run):
    tabs = [t for t in run.get("tab_results", []) if t.get("status") == "ok"]
    agg = {k: run.get(k) for k in ("browser", "tabs", "status", "startup_s", "load_wall_s", "load_cpu_s",
                                   "idle_cpu_pct", "rss_mb_mean", "rss_mb_peak", "footprint_mb_mean",
                                   "footprint_mb_peak", "process_count")}
    agg["rep"] = run.get("rep")
    for at, value in (run.get("checkpoints_mb") or {}).items():
        agg[f"footprint_mb_at_{at}"] = value
    agg["tab_states"] = run.get("tab_states")
    agg["tabs_ok"] = len(tabs)
    agg["tabs_failed"] = [{"url": t["url"], "status": t.get("status"), "error": t.get("error")}
                          for t in run.get("tab_results", []) if t.get("status") != "ok"]
    for key in ("ttfb", "dcl", "load", "fcp"):
        value = _median(t.get(key) for t in tabs)
        agg[f"{key}_ms_median"] = round(value, 1) if value is not None else None
    return agg


SUMMARY_FIELDS = [
    ("footprint_mb_mean", "Memory, phys_footprint mean (MiB)"),
    ("footprint_mb_peak", "Memory, phys_footprint peak (MiB)"),
    ("rss_mb_mean", "Memory, RSS sum mean (MiB)"),
    ("idle_cpu_pct", "Idle CPU (% of one core)"),
    ("load_cpu_s", "Load-phase CPU (s)"),
    ("load_wall_s", "Load-phase wall time (s)"),
    ("ttfb_ms_median", "TTFB median (ms)"),
    ("fcp_ms_median", "FCP median (ms)"),
    ("dcl_ms_median", "DOMContentLoaded median (ms)"),
    ("load_ms_median", "Load event median (ms)"),
    ("process_count", "Processes"),
    ("startup_s", "Startup to CDP ready (s)"),
]


def summary_fields(runs):
    """The fixed fields, with one memory row per checkpoint after the mean and peak."""
    times = sorted({int(k.rsplit("_", 1)[1]) for r in runs for k in r if k.startswith("footprint_mb_at_")})
    checkpoints = [(f"footprint_mb_at_{t}", f"Memory, phys_footprint {t} s after loading (MiB)") for t in times]
    return SUMMARY_FIELDS[:2] + checkpoints + SUMMARY_FIELDS[2:]


def summarize(raw, baseline):
    runs = [dict(per_run_aggregate(r)) for r in raw["runs"]]
    fields = summary_fields(runs)
    browsers = list(dict.fromkeys(r["browser"] for r in runs))
    scenarios = sorted({r["tabs"] for r in runs})
    table = {}
    for tabs in scenarios:
        for browser in browsers:
            rs = [r for r in runs if r["browser"] == browser and r["tabs"] == tabs and r["status"] == "ok"]
            entry = {"runs_ok": len(rs)}
            for key, _ in fields:
                vals = [r[key] for r in rs if r.get(key) is not None]
                entry[key] = {"median": round(statistics.median(vals), 2) if vals else None,
                              "min": min(vals) if vals else None, "max": max(vals) if vals else None}
            entry["tab_failures"] = sum(len(r["tabs_failed"]) for r in rs)
            table.setdefault(str(tabs), {})[browser] = entry
    return {"browsers": browsers, "scenarios": scenarios, "baseline": baseline, "fields": fields,
            "per_scenario": table, "per_run": runs}


def markdown_tables(summary):
    lines = []
    base = summary["baseline"]
    for tabs in summary["scenarios"]:
        cols = summary["browsers"]
        lines.append(f"\n### {tabs} tab{'s' if tabs != 1 else ''}\n")
        header = "| Metric | " + " | ".join(cols)
        others = [c for c in cols if c != base] if base in cols else []
        header += "".join(f" | {c} vs {base}" for c in others) + " |"
        lines.append(header)
        lines.append("|" + " --- |" * (1 + len(cols) + len(others)))
        for key, label in summary["fields"]:
            row = f"| {label} |"
            for c in cols:
                e = summary["per_scenario"][str(tabs)][c][key]
                row += " n/a |" if e["median"] is None else f" {e['median']:g} ({e['min']:g} to {e['max']:g}) |"
            for c in others:
                a = summary["per_scenario"][str(tabs)][c][key]["median"]
                b = summary["per_scenario"][str(tabs)][base][key]["median"]
                row += " n/a |" if not a or not b else f" {100.0 * (a - b) / b:+.1f}% |"
            lines.append(row)
    return "\n".join(lines)


# ---------------------------------------------------------------- main

def machine_info():
    def sysctl(name):
        return subprocess.run(["sysctl", "-n", name], capture_output=True, text=True).stdout.strip()
    sw = subprocess.run(["sw_vers"], capture_output=True, text=True).stdout
    return {"cpu": sysctl("machdep.cpu.brand_string"), "ncpu": sysctl("hw.ncpu"),
            "memsize_bytes": int(sysctl("hw.memsize") or 0), "sw_vers": sw.strip(),
            "kernel": platform.release(), "python": platform.python_version()}


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--browser", action="append", metavar="NAME=PATH",
                   help="browser under test: label and path to a .app bundle or executable (repeat)")
    p.add_argument("--tabs", default="1,10,20", help="comma-separated tab counts (default 1,10,20)")
    p.add_argument("--runs", type=int, default=3, help="repetitions per browser and scenario (default 3)")
    p.add_argument("--seed", type=int, default=20261211, help="seed for picking sites from the pool")
    p.add_argument("--sites", type=int, default=20, help="number of sites drawn from the pool (default 20)")
    p.add_argument("--tab-timeout", type=float, default=45.0, help="per-tab load timeout in s (default 45)")
    p.add_argument("--settle", type=float, default=15.0, help="settle time after loading in s (default 15)")
    p.add_argument("--sample-seconds", type=int, default=30, help="idle sampling window in s (default 30)")
    p.add_argument("--pre-load-wait", type=float, default=2.0,
                   help="wait after CDP is ready before opening tabs, in s (default 2)")
    p.add_argument("--warmup", type=int, default=1,
                   help="unrecorded launches per browser before measuring (default 1)")
    p.add_argument("--browser-flags", action="append", default=[], metavar="NAME=FLAGS",
                   help="extra command-line flags for one browser label, space separated (repeat)")
    p.add_argument("--browser-prefs", action="append", default=[], metavar="NAME=JSON",
                   help="JSON object written as that browser's new profile Preferences before launch (repeat)")
    p.add_argument("--detach", action="store_true",
                   help="detach DevTools from each tab once it loaded, so tabs can sleep, and record "
                        "each tab's state after sampling")
    p.add_argument("--checkpoints", default="",
                   help="comma-separated seconds after loading at which to report the memory footprint; "
                        "each must fall inside the sampling window")
    p.add_argument("--work-dir", help="scratch directory for disposable profiles and browser logs")
    p.add_argument("--out", help="raw results JSON path (default <work-dir>/results-<timestamp>.json)")
    p.add_argument("--keep-profiles", action="store_true", help="do not delete profiles after each run")
    p.add_argument("--summarize", metavar="RAW_JSON", help="summarize an existing raw results file and exit")
    p.add_argument("--baseline", help="browser label to compare against in the summary")
    p.add_argument("--compact-out", help="with --summarize: write compact summary JSON here")
    args = p.parse_args(argv)
    args.extra_flags, args.extra_prefs = {}, {}
    for item in args.browser_flags:
        label, sep, flags = item.partition("=")
        if not sep:
            p.error(f"--browser-flags must be NAME=FLAGS, got {item!r}")
        args.extra_flags[label] = flags.split()
    for item in args.browser_prefs:
        label, sep, text = item.partition("=")
        try:
            args.extra_prefs[label] = json.loads(text) if sep else None
        except ValueError as exc:
            p.error(f"--browser-prefs {label}: {exc}")
        if not isinstance(args.extra_prefs[label], dict):
            p.error(f"--browser-prefs must be NAME=JSON object, got {item!r}")
    try:
        args.checkpoint_times = [int(t) for t in args.checkpoints.split(",") if t.strip()]
    except ValueError:
        p.error("--checkpoints must be comma-separated whole seconds")
    for at in args.checkpoint_times:
        if not args.settle < at <= args.settle + args.sample_seconds:
            p.error(f"checkpoint {at} s is outside the sampling window "
                    f"({args.settle:g} s to {args.settle + args.sample_seconds:g} s after loading)")
    if not args.summarize:
        if not args.browser or not args.work_dir:
            p.error("--browser and --work-dir are required unless --summarize is given")
        try:
            args.tab_counts = [int(x) for x in args.tabs.split(",")]
        except ValueError:
            p.error(f"--tabs must be comma-separated integers, got {args.tabs!r}")
        if any(n < 1 or n > args.sites for n in args.tab_counts):
            p.error(f"tab counts must be between 1 and --sites ({args.sites})")
        if args.runs < 1:
            p.error("--runs must be at least 1")
    return args


def do_summarize(args):
    try:
        with open(args.summarize) as f:
            raw = json.load(f)
    except (OSError, ValueError) as exc:
        raise BenchmarkError(f"cannot read raw results {args.summarize}: {exc}") from exc
    summary = summarize(raw, args.baseline)
    if args.baseline and args.baseline not in summary["browsers"]:
        raise BenchmarkError(f"--baseline {args.baseline!r} is not one of {summary['browsers']}")
    print(markdown_tables(summary))
    if args.compact_out:
        compact = {k: raw[k] for k in ("started", "finished", "machine", "seed", "sites",
                                        "flags_common", "settings") if k in raw}
        compact.update(summary)
        compact["elapsed_s"] = raw.get("elapsed_s")
        compact["browser_details"] = [
            {"name": b["name"], "bundle": b.get("bundle"),
             "reported": (b.get("reported_version") or {}).get("Browser"),
             "user_agent": (b.get("reported_version") or {}).get("User-Agent")}
            for b in raw.get("browsers", [])]
        with open(args.compact_out, "w") as f:
            json.dump(compact, f, indent=1)
            f.write("\n")
        print(f"\nwrote {args.compact_out}")
    return 0


def main(argv=None):
    args = parse_args(argv)
    if args.summarize:
        return do_summarize(args)
    browsers = []
    for spec in args.browser:
        if "=" not in spec:
            raise BenchmarkError(f"--browser must be NAME=PATH, got {spec!r}")
        name, path = spec.split("=", 1)
        exe, meta = resolve_executable(path)
        browsers.append({"name": name, "path": path, "exe": exe, "bundle": meta})
    sites = random.Random(args.seed).sample(SITE_POOL, args.sites)
    os.makedirs(args.work_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = args.out or os.path.join(args.work_dir, f"results-{stamp}.json")
    raw = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "machine": machine_info(), "seed": args.seed,
           "site_pool_size": len(SITE_POOL), "sites": sites, "flags_common": COMMON_FLAGS,
           "settings": {k: getattr(args, k) for k in ("tab_counts", "runs", "tab_timeout", "settle",
                                                       "sample_seconds", "pre_load_wait", "warmup",
                                                       "detach", "checkpoint_times", "extra_flags",
                                                       "extra_prefs")},
           "browsers": browsers, "runs": []}
    t_start = time.monotonic()

    def write():
        raw["elapsed_s"] = round(time.monotonic() - t_start, 1)
        with open(out + ".tmp", "w") as f:
            json.dump(raw, f, indent=1)
        os.replace(out + ".tmp", out)

    def on_signal(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")
    signal.signal(signal.SIGTERM, on_signal)

    failures = 0
    try:
        for b in browsers:
            for i in range(args.warmup):
                # Unrecorded launch so the first measured run is not an OS-cold start.
                warm = Browser(b["exe"], os.path.join(args.work_dir, "profiles",
                                                      f"warmup-{b['name'].replace(' ', '_')}-{i}-{stamp}"),
                               free_port())
                try:
                    startup_s, version = warm.launch()
                    b.setdefault("warmup_startup_s", []).append(round(startup_s, 3))
                    b["reported_version"] = version
                    print(f"warm-up {b['name']}: {version.get('Browser')} ready in {startup_s:.2f}s", flush=True)
                finally:
                    warm.kill()
                    shutil.rmtree(warm.profile_dir, ignore_errors=True)
        for rep in range(1, args.runs + 1):
            for tabs in args.tab_counts:
                order = browsers[rep - 1:] + browsers[:rep - 1]  # rotate who goes first
                for b in order:
                    run_dir = os.path.join(args.work_dir, "profiles",
                                           f"{b['name'].replace(' ', '_')}-{tabs}tabs-rep{rep}-{stamp}")
                    print(f"[rep {rep}/{args.runs}] {b['name']}: {tabs} tab(s)", flush=True)
                    result = run_once(b["name"], b["exe"], sites[:tabs], args, run_dir)
                    result["rep"] = rep
                    raw["runs"].append(result)
                    failures += result["status"] != "ok"
                    if not args.keep_profiles:
                        shutil.rmtree(run_dir, ignore_errors=True)
                    if result["status"] == "ok":
                        print(f"    startup {result['startup_s']}s, load CPU {result['load_cpu_s']}s, idle CPU "
                              f"{result['idle_cpu_pct']}%, footprint {result['footprint_mb_mean']} MiB, RSS "
                              f"{result['rss_mb_mean']} MiB, {result['process_count']} procs", flush=True)
                    write()
    except KeyboardInterrupt:
        raw["interrupted"] = True
        write()
        print(f"interrupted; partial results in {out}", file=sys.stderr)
        return 130
    raw["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    write()
    print(f"wrote {out} in {raw['elapsed_s']}s; {failures} failed run(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
