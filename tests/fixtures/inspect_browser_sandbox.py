"""Asks macOS what the sandboxed children of an owned, synthetic browser may do.

Without --other-root it checks that every renderer is sandboxed. With --other-root it also
checks that no child process can read or change another live user-data root. The kernel answers
for the running process (`sandbox_check` with a path), so nothing is opened, changed or logged.
"""

import argparse
import ctypes
import json
import os
import subprocess
from collections import Counter
from pathlib import Path

FILTER_NONE = 0
FILTER_PATH = 1
FILE_OPERATIONS = ("file-read-data", "file-write-data", "file-write-unlink")
DIRECTORY_OPERATIONS = ("file-read-data", "file-write-create", "file-write-unlink")
# Stores that must exist in a root before a denial means anything.
REQUIRED_STORES = ("Local State", "Preferences", "Encrypted History", "Cookies")
REQUIRED_PROCESSES = ("renderer", "network.mojom.NetworkService")

sandbox = ctypes.CDLL("/usr/lib/libsandbox.1.dylib", use_errno=True)
# The path is a variadic argument, so it must stay out of argtypes.
sandbox.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
sandbox.sandbox_check.restype = ctypes.c_int
NO_REPORT = ctypes.c_int.in_dll(sandbox, "SANDBOX_CHECK_NO_REPORT").value


class ProcessGone(RuntimeError):
    """The process exited, so macOS gave no answer about its sandbox."""


def query(pid, operation, path):
    ctypes.set_errno(0)
    if path is None:
        state = sandbox.sandbox_check(pid, None, FILTER_NONE)
    else:
        state = sandbox.sandbox_check(
            pid,
            operation.encode(),
            FILTER_PATH | NO_REPORT,
            ctypes.c_char_p(os.fsencode(path)),
        )
    error = ctypes.get_errno()
    # A process that exited also returns 1, with errno set. It is not a denial.
    if error or state not in (0, 1):
        if command_line(pid) is None:
            raise ProcessGone(f"Process {pid} exited during inspection")
        raise RuntimeError(f"sandbox_check failed for {pid} {operation}: {state}; errno {error}")
    return state


def is_sandboxed(pid):
    return query(pid, "any", None) == 1


def is_allowed(pid, operation, path):
    return query(pid, operation, path) == 0


def process_field(pid, field):
    result = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", f"{field}="], text=True, capture_output=True
    )
    return result.stdout.strip() or None


def command_line(pid):
    command = process_field(pid, "command")
    return None if command is None or "<defunct>" in command else command


def switch(command, name):
    marker = f"--{name}="
    return command.split(marker, 1)[1].split(" ", 1)[0] if marker in command else None


def process_kind(command):
    return switch(command, "utility-sub-type") or switch(command, "type") or "unknown"


def children(browser_pid):
    listing = subprocess.run(
        ["/usr/bin/pgrep", "-P", str(browser_pid)], text=True, capture_output=True
    ).stdout
    found = {}
    for pid in map(int, listing.split()):
        command = command_line(pid)
        if command is not None:
            found[pid] = process_kind(command)
    return found


def inventory(root):
    """Every file and directory of a live root. A missing path would also look denied."""
    paths = [root]
    for directory, directories, files in os.walk(root):
        for name in directories + files:
            path = Path(directory, name)
            if not path.is_symlink():
                paths.append(path)
    names = {path.name for path in paths}
    missing = [name for name in REQUIRED_STORES if name not in names]
    if missing:
        raise RuntimeError(f"{root} is not a live user-data root; missing {missing}")
    return paths


def exposed_paths(pid, paths):
    """Returns the accesses that the process is allowed and the number that were denied."""
    exposed = []
    denied = 0
    for path in paths:
        operations = DIRECTORY_OPERATIONS if path.is_dir() else FILE_OPERATIONS
        for operation in operations:
            if is_allowed(pid, operation, path):
                exposed.append(f"{operation} {path}")
            elif path.exists():
                denied += 1
    return exposed, denied


def check_denial(processes, other_root, own_root):
    """Fails if any process can read or change other_root."""
    other_root = other_root.resolve(strict=True)
    own_root = own_root.resolve(strict=True)
    if other_root.is_relative_to(own_root) or own_root.is_relative_to(other_root):
        raise RuntimeError("The two roots must be separate")
    paths = inventory(other_root)
    own_cookies = [path for path in inventory(own_root) if path.name == "Cookies"]
    checked = Counter()
    denied = 0
    for pid, kind in processes.items():
        try:
            if not is_sandboxed(pid):
                raise RuntimeError(f"{kind} process {pid} is not sandboxed")
            # Every Chromium policy lets a process read its own executable. If macOS says
            # otherwise, its answers for this process prove nothing.
            executable = process_field(pid, "comm")
            if executable is None:
                raise ProcessGone(f"Process {pid} exited during inspection")
            if not is_allowed(pid, "file-read-data", os.path.realpath(executable)):
                raise RuntimeError(f"{kind} process {pid} cannot read its own executable")
            if kind == "network.mojom.NetworkService" and not any(
                is_allowed(pid, "file-read-data", path) for path in own_cookies
            ):
                raise RuntimeError("The network service cannot read its own root's cookies")
            exposed, count = exposed_paths(pid, paths)
        except ProcessGone:
            continue
        if exposed:
            raise RuntimeError(
                f"{kind} process {pid} can access another root: "
                f"{len(exposed)} accesses, such as {exposed[:5]}"
            )
        checked[kind] += 1
        denied += count
    missing = [kind for kind in REQUIRED_PROCESSES if not checked[kind]]
    if missing:
        raise RuntimeError(f"No live {missing} process was inspected")
    return {
        "processes": dict(sorted(checked.items())),
        "paths": len(paths),
        "denied_accesses": denied,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser-pid", type=int, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--other-root", type=Path)
    args = parser.parse_args()
    if not 0 < args.browser_pid < 2**31:
        raise ValueError("Invalid owned browser PID")
    browser = command_line(args.browser_pid) or ""
    if f"--user-data-dir={args.profile}" not in browser or "--headless" not in browser:
        raise RuntimeError("Refusing to inspect a browser outside the synthetic headless profile")
    processes = children(args.browser_pid)
    renderers = 0
    for pid, kind in processes.items():
        if kind != "renderer":
            continue
        try:
            if not is_sandboxed(pid):
                raise RuntimeError(f"Owned renderer {pid} is not sandboxed")
        except ProcessGone:
            continue
        renderers += 1
    if not renderers:
        raise RuntimeError("No owned renderer was available for native sandbox inspection")
    report = {"native_sandboxed_renderers": renderers, "method": "sandbox_check"}
    if args.other_root is not None:
        report["other_root_denied"] = check_denial(processes, args.other_root, args.profile)
        # The browser process is not sandboxed. Record that instead of implying a boundary.
        history = next(
            path for path in inventory(args.other_root.resolve()) if path.name == "Encrypted History"
        )
        report["browser_process_can_read_other_root"] = is_allowed(
            args.browser_pid, "file-read-data", history
        )
    print(json.dumps(report))


if __name__ == "__main__":
    main()
