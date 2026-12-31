"""Checks tests/fixtures/inspect_browser_sandbox.py against real macOS sandboxes.

Small idle processes run under sandbox-exec with synthetic policies and roots. No browser, real
profile or network is involved.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/fixtures"))
import inspect_browser_sandbox as inspector  # noqa: E402

RENDERER = "renderer"
NETWORK = "network.mojom.NetworkService"
STORES = ("Local State", "Default/Preferences", "Default/Encrypted History", "Default/Network/Cookies")


class LiveStorageDenialTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        # One root's path is a prefix of the other's, like the original and managed roots.
        self.own = self.root(base / "Stainless")
        self.other = self.root(base / "Stainless Profiles/profiles/p-synthetic/data")

    def root(self, path):
        for store in STORES:
            (path / store).parent.mkdir(parents=True, exist_ok=True)
            (path / store).write_text("synthetic")
        return path

    def start(self, *rules, sandboxed=True):
        command = ["/bin/sh", "-c", "echo ready; read -r line"]
        if sandboxed:
            deny = f'(deny file-read* file-write* (subpath "{self.own.parent}"))'
            policy = "".join(["(version 1)(allow default)", deny, *rules])
            command = ["/usr/bin/sandbox-exec", "-p", policy, *command]
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        self.addCleanup(self.stop, process)
        self.assertEqual(process.stdout.readline(), "ready\n")
        return process

    def stop(self, process):
        process.kill()
        process.communicate()

    def network(self, *rules):
        own = f'(allow file-read* file-write* (subpath "{self.own}/Default/Network"))'
        return self.start(own, *rules)

    def check(self, renderer, network):
        return inspector.check_denial(
            {renderer.pid: RENDERER, network.pid: NETWORK}, self.other, self.own
        )

    def test_denied_processes_pass_for_every_path(self):
        result = self.check(self.start(), self.network())
        self.assertEqual(result["processes"], {NETWORK: 1, RENDERER: 1})
        # The root, Default, Network and four stores, three operations, two processes.
        self.assertEqual(result["paths"], 7)
        self.assertEqual(result["denied_accesses"], 7 * 3 * 2)

    def test_one_exposed_store_fails_for_each_operation(self):
        store = self.other / "Default/Encrypted History"
        for operation in inspector.FILE_OPERATIONS:
            with self.subTest(operation):
                renderer = self.start(f'(allow {operation} (literal "{store}"))')
                with self.assertRaisesRegex(RuntimeError, f"{operation} .*Default/Encrypted History"):
                    self.check(renderer, self.network())

    def test_network_service_reaching_the_other_root_fails(self):
        network = self.network(f'(allow file-read* (subpath "{self.other}/Default/Network"))')
        with self.assertRaisesRegex(RuntimeError, "NetworkService process .* another root"):
            self.check(self.start(), network)

    def test_creating_files_in_the_other_root_fails(self):
        renderer = self.start(f'(allow file-write-create (literal "{self.other}"))')
        with self.assertRaisesRegex(RuntimeError, "file-write-create"):
            self.check(renderer, self.network())

    def test_unsandboxed_process_fails(self):
        with self.assertRaisesRegex(RuntimeError, "is not sandboxed"):
            self.check(self.start(sandboxed=False), self.network())

    def test_exited_process_is_not_counted_as_denied(self):
        renderer = self.start()
        self.stop(renderer)
        with self.assertRaisesRegex(RuntimeError, r"No live \['renderer'\] process"):
            self.check(renderer, self.network())

    def test_network_service_must_reach_its_own_cookies(self):
        with self.assertRaisesRegex(RuntimeError, "own root's cookies"):
            self.check(self.start(), self.start())

    def test_process_that_is_denied_everything_proves_nothing(self):
        renderer = self.start('(deny file-read-data (subpath "/bin"))')
        with self.assertRaisesRegex(RuntimeError, "cannot read its own executable"):
            self.check(renderer, self.network())

    def test_incomplete_or_nested_roots_are_refused(self):
        network = self.network()
        (self.other / "Default/Encrypted History").unlink()
        with self.assertRaisesRegex(RuntimeError, r"missing \['Encrypted History'\]"):
            self.check(self.start(), network)
        nested = self.root(self.own / "nested")
        with self.assertRaisesRegex(RuntimeError, "must be separate"):
            inspector.check_denial({network.pid: NETWORK}, nested, self.own)


if __name__ == "__main__":
    unittest.main()
