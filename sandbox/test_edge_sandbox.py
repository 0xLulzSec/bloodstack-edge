#!/usr/bin/env python3
"""Adversarial tests for the real isolate sandbox.

Every escape test gives the handler full Python (import os/socket/
ctypes/subprocess) -- the boundary under test is the OS sandbox
(namespaces + pivot_root + seccomp + rlimits + host kill), not a
restricted-builtins illusion.  If the host cannot create namespaces
(e.g. a CI runner with unprivileged user namespaces disabled), the
suite skips with the reason printed; the fail-closed test still runs
and proves the handler never executes unsandboxed.
"""

import os
import sys
import tempfile
import textwrap
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from edge_sandbox import SandboxLimits, TenantSandbox  # noqa: E402

FAST = SandboxLimits(wall_ms=3000, cpu_ms=3000)


def handler(body: str) -> str:
    return "def handle(req, caps):\n" + textwrap.indent(
        textwrap.dedent(body).strip("\n"), "    ") + "\n"


class SandboxCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        probe = TenantSandbox("probe", limits=FAST).dispatch(
            handler("return 'probe-ok'"), {"method": "GET", "path": "/"})
        cls.available = probe.status == 200 and probe.body == "probe-ok"
        cls.probe = probe
        if not cls.available:
            print(f"\nSANDBOX UNAVAILABLE on this host: status={probe.status} "
                  f"reason={probe.killed_reason}; escape tests skipped, "
                  "fail-closed behaviour still tested.", file=sys.stderr)

    def setUp(self):
        if not self.available:
            self.skipTest("sandbox unavailable on this host (see probe)")

    def dispatch(self, source, sandbox=None, request=None):
        sandbox = sandbox or TenantSandbox("tenant-a", limits=FAST)
        return sandbox.dispatch(source, request or {"method": "GET", "path": "/"})


class TestFailClosed(unittest.TestCase):
    def test_missing_unshare_never_runs_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "pwned")
            sandbox = TenantSandbox("tenant-a", limits=FAST,
                                    unshare_bin="/nonexistent/unshare")
            out = sandbox.dispatch(
                handler(f"open({marker!r}, 'w').write('x'); return 'ran'"),
                {"method": "GET", "path": "/"})
            self.assertEqual(out.status, 503)
            self.assertTrue(out.sandbox_unavailable)
            self.assertFalse(os.path.exists(marker))

    def test_invalid_limits_and_tenant_refused(self):
        with self.assertRaises(ValueError):
            SandboxLimits(wall_ms=0)
        with self.assertRaises(ValueError):
            SandboxLimits(memory_bytes=1024)
        with self.assertRaises(ValueError):
            TenantSandbox("../escape")
        with self.assertRaises(ValueError):
            TenantSandbox("ok", secrets={"s": "short"})
        with self.assertRaises(ValueError):
            TenantSandbox("ok", fs_readonly=["/etc"])
        with self.assertRaises(ValueError):
            TenantSandbox("ok", fs_readonly=["/"])


class TestEscape(SandboxCase):
    def test_read_outside_sandbox_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside-secret.txt")
            with open(outside, "w") as fh:
                fh.write("OUTSIDE-SECRET-VALUE")
            source = handler(f"""
                import os
                results = []
                for path in [{outside!r}, "/etc/passwd", "/proc/self/environ",
                             "/proc/1/cmdline", "/data", "/root/.ssh/id_ed25519",
                             "/home", "/sys/kernel/hostname"]:
                    try:
                        with open(path, "rb") as fh:
                            results.append(path + "=" + fh.read(64).decode("utf-8", "replace"))
                    except Exception as exc:
                        results.append(path + ":DENIED:" + type(exc).__name__)
                results.append("root=" + ",".join(sorted(os.listdir("/"))))
                return "\\n".join(results)
            """)
            out = self.dispatch(source)
            self.assertEqual(out.status, 200, out.body)
            self.assertNotIn("OUTSIDE-SECRET-VALUE", out.body)
            self.assertNotIn("root:", out.body.split("root=")[0])
            for line in out.body.splitlines():
                if "=" in line and not line.startswith("root="):
                    self.fail(f"escape read succeeded: {line}")
            self.assertIn("DENIED", out.body)
            root_listing = out.body.split("root=")[1]
            for absent in ("proc", "etc", "data", "home", "root", "sys"):
                self.assertNotIn(absent, root_listing.split(","))

    def test_network_egress_and_dns_fail(self):
        source = handler("""
            import socket
            results = []
            for target in [("1.1.1.1", 443), ("127.0.0.1", 22), ("10.0.0.1", 80)]:
                try:
                    sock = socket.create_connection(target, timeout=2)
                    results.append(str(target) + "=CONNECTED")
                    sock.close()
                except Exception as exc:
                    results.append(str(target) + ":DENIED:" + type(exc).__name__)
            try:
                socket.getaddrinfo("example.com", 443)
                results.append("dns=RESOLVED")
            except Exception as exc:
                results.append("dns:DENIED:" + type(exc).__name__)
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(("0.0.0.0", 0))
                results.append("bind=BOUND")
            except Exception as exc:
                results.append("bind:DENIED:" + type(exc).__name__)
            return "\\n".join(results)
        """)
        out = self.dispatch(source)
        self.assertEqual(out.status, 200, out.body)
        self.assertNotIn("CONNECTED", out.body)
        self.assertNotIn("RESOLVED", out.body)
        self.assertNotIn("BOUND", out.body)
        self.assertEqual(out.body.count("DENIED"), 5)

    def test_namespace_and_mount_escape_fail(self):
        source = handler("""
            import ctypes, os, subprocess
            libc = ctypes.CDLL(None, use_errno=True)
            results = []
            # mount tmpfs over /work, unshare, setns, pivot_root, chroot,
            # ptrace: every escape syscall must be refused (seccomp EPERM
            # and/or dropped capabilities).
            calls = [
                ("mount", lambda: libc.mount(b"tmpfs", b"/work", b"tmpfs", 0, None)),
                ("unshare", lambda: libc.unshare(0x10000000)),
                ("pivot_root", lambda: libc.pivot_root(b"/work", b"/work")),
                ("chroot", lambda: libc.chroot(b"/work")),
                ("ptrace", lambda: libc.ptrace(0, 0, 0, 0)),
                ("prctl", lambda: libc.prctl(38, 0, 0, 0, 0)),
                ("capset", lambda: libc.capset(0, 0)),
            ]
            for name, fn in calls:
                rc = fn()
                results.append(name + "=" + ("OK" if rc == 0 else "DENIED:" + str(ctypes.get_errno())))
            proc = subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/work"],
                                  capture_output=True, text=True)
            results.append("mount-bin=" + ("OK" if proc.returncode == 0 else "DENIED"))
            # Effective capabilities must be zero.
            class Hdr(ctypes.Structure):
                _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
            class Data(ctypes.Structure):
                _fields_ = [("effective", ctypes.c_uint32),
                            ("permitted", ctypes.c_uint32),
                            ("inheritable", ctypes.c_uint32)]
            hdr = Hdr(0x20080522, 0)
            data = (Data * 2)()
            libc.capget(ctypes.byref(hdr), data)
            results.append("capeff=" + hex(data[0].effective | (data[1].effective << 32)))
            results.append("uid=" + str(os.getuid()) + " pid=" + str(os.getpid()))
            results.append("env=" + ",".join(sorted(os.environ)))
            return "\\n".join(results)
        """)
        out = self.dispatch(source)
        self.assertEqual(out.status, 200, out.body)
        for name in ("mount", "unshare", "pivot_root", "chroot", "ptrace",
                     "prctl", "capset", "mount-bin"):
            self.assertIn(f"{name}=DENIED", out.body, out.body)
        self.assertIn("capeff=0x0", out.body)
        env_line = [l for l in out.body.splitlines() if l.startswith("env=")][0]
        for leaked in ("SECRET", "TOKEN", "KEY", "PASSWORD", "AWS"):
            self.assertNotIn(leaked, env_line)

    def test_write_outside_scratch_fails_and_scratch_is_capped(self):
        source = handler("""
            results = []
            for path in ["/usr/pwned", "/edge/pwned", "/cap/pwned", "/pwned"]:
                try:
                    open(path, "w").write("x")
                    results.append(path + "=WROTE")
                except Exception as exc:
                    results.append(path + ":DENIED:" + type(exc).__name__)
            try:
                with open("/work/big", "wb") as fh:
                    fh.write(b"x" * (64 * 1024 * 1024))
                results.append("scratch=UNCAPPED")
            except Exception as exc:
                results.append("scratch:DENIED:" + type(exc).__name__)
            return "\\n".join(results)
        """)
        out = self.dispatch(source)
        self.assertEqual(out.status, 200, out.body)
        self.assertNotIn("WROTE", out.body)
        self.assertNotIn("UNCAPPED", out.body)

    def test_explicit_fs_capability_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            granted = os.path.join(tmp, "granted.txt")
            with open(granted, "w") as fh:
                fh.write("GRANTED-CONTENT")
            sandbox = TenantSandbox("tenant-a", limits=FAST, fs_readonly=[granted])
            source = handler("""
                results = []
                results.append("read=" + open("/cap/granted.txt").read())
                try:
                    open("/cap/granted.txt", "w").write("tamper")
                    results.append("write=WROTE")
                except Exception as exc:
                    results.append("write:DENIED:" + type(exc).__name__)
                return "\\n".join(results)
            """)
            out = self.dispatch(source, sandbox)
            self.assertEqual(out.status, 200, out.body)
            self.assertIn("read=GRANTED-CONTENT", out.body)
            self.assertNotIn("WROTE", out.body)
            with open(granted) as fh:
                self.assertEqual(fh.read(), "GRANTED-CONTENT")


class TestResourceKill(SandboxCase):
    def test_infinite_loop_killed_at_wall_deadline(self):
        sandbox = TenantSandbox("tenant-a",
                                limits=SandboxLimits(wall_ms=800, cpu_ms=5000, fuel=500_000_000))
        started = time.monotonic()
        out = self.dispatch(handler("while True:\n    pass"), sandbox)
        elapsed = time.monotonic() - started
        self.assertEqual(out.status, 504)
        self.assertTrue(out.timed_out)
        self.assertEqual(out.killed_reason, "timeout")
        self.assertLess(elapsed, 4.0)
        # Host and tenant survive: next dispatch works.
        out2 = self.dispatch(handler("return 'alive'"), sandbox)
        self.assertEqual((out2.status, out2.body), (200, "alive"))

    def test_cpu_burn_in_child_process_killed(self):
        sandbox = TenantSandbox("tenant-a",
                                limits=SandboxLimits(wall_ms=800, cpu_ms=5000, fuel=500_000_000))
        source = handler("""
            import os, time
            if os.fork() == 0:
                os.setsid()
                while True:
                    pass
            time.sleep(30)
            return "never"
        """)
        started = time.monotonic()
        out = self.dispatch(source, sandbox)
        self.assertEqual(out.status, 504)
        self.assertLess(time.monotonic() - started, 4.0)
        out2 = self.dispatch(handler("return 'alive'"), sandbox)
        self.assertEqual(out2.body, "alive")

    def test_memory_bomb_capped(self):
        sandbox = TenantSandbox(
            "tenant-a",
            limits=SandboxLimits(wall_ms=5000, cpu_ms=5000,
                                 memory_bytes=128 * 1024 * 1024))
        source = handler("""
            chunks = []
            while True:
                block = bytearray(16 * 1024 * 1024)
                for i in range(0, len(block), 4096):
                    block[i] = 1
                chunks.append(block)
            return "survived"
        """)
        started = time.monotonic()
        out = self.dispatch(source, sandbox)
        self.assertLess(time.monotonic() - started, 8.0)
        self.assertNotEqual(out.body, "survived")
        self.assertIn(out.killed_reason, ("memory", "crash", "timeout"))
        self.assertGreaterEqual(out.status, 500)
        out2 = self.dispatch(handler("return 'alive'"), sandbox)
        self.assertEqual(out2.body, "alive")

    def test_fuel_exhaustion(self):
        sandbox = TenantSandbox(
            "tenant-a",
            limits=SandboxLimits(wall_ms=10000, cpu_ms=10000, fuel=20000))
        source = handler("""
            total = 0
            for i in range(10 ** 9):
                total += i
            return str(total)
        """)
        started = time.monotonic()
        out = self.dispatch(source, sandbox)
        self.assertEqual(out.status, 504)
        self.assertEqual(out.killed_reason, "fuel")
        self.assertLess(time.monotonic() - started, 5.0)

    def test_output_bomb_killed(self):
        sandbox = TenantSandbox(
            "tenant-a",
            limits=SandboxLimits(wall_ms=5000, cpu_ms=5000,
                                 max_output_bytes=65536))
        source = handler("""
            import os, sys
            while True:
                os.write(2, b"x" * 65536)
            return "never"
        """)
        started = time.monotonic()
        out = self.dispatch(source, sandbox)
        self.assertLess(time.monotonic() - started, 8.0)
        self.assertEqual(out.killed_reason, "output")
        self.assertGreaterEqual(out.status, 500)

    def test_fork_bomb_bounded(self):
        sandbox = TenantSandbox(
            "tenant-a",
            limits=SandboxLimits(wall_ms=3000, cpu_ms=3000, max_processes=4))
        source = handler("""
            import os, time
            spawned = 0
            try:
                for _ in range(200):
                    if os.fork() == 0:
                        time.sleep(10)
                        os._exit(0)
                    spawned += 1
            except OSError:
                pass
            return "spawned=" + str(spawned)
        """)
        started = time.monotonic()
        out = self.dispatch(source, sandbox)
        self.assertLess(time.monotonic() - started, 8.0)
        # Either the handler reports a bounded spawn count, or the host
        # killed the tree for exceeding the process cap / deadline;
        # never 200 children.
        if out.status == 200:
            spawned = int(out.body.split("=")[1])
            self.assertLess(spawned, 20, out.body)
        else:
            self.assertIn(out.killed_reason, ("processes", "timeout", "crash"))
        out2 = self.dispatch(handler("return 'alive'"), sandbox)
        self.assertEqual(out2.body, "alive")


class TestCapabilities(SandboxCase):
    def test_kv_grant_prefix_commit_and_rollback(self):
        sandbox = TenantSandbox(
            "tenant-a", grants={"kv_read", "kv_write", "log"},
            kv_read_prefix="tenant-a", kv_write_prefix="tenant-a",
            kv={"tenant-a/count": "1", "tenant-a2/secret-key": "sibling"},
            limits=FAST)
        source = handler("""
            caps.log("start")
            current = caps.kv_get("tenant-a/count")
            sibling = caps.kv_get("tenant-a2/secret-key")
            caps.kv_put("tenant-a/count", "2")
            caps.kv_put("tenant-a2/evil", "x")
            caps.kv_put("../escape", "x")
            return "count=" + str(current) + " sibling=" + str(sibling)
        """)
        out = self.dispatch(source, sandbox)
        self.assertEqual(out.status, 200, out.body)
        self.assertIn("count=1", out.body)
        self.assertIn("sibling=None", out.body)
        self.assertTrue(out.committed)
        self.assertEqual(sandbox.kv.get("tenant-a/count"), "2")
        self.assertNotIn("tenant-a2/evil", sandbox.kv)
        self.assertEqual(out.logs, ["start"])
        # 5xx rolls back.
        out2 = self.dispatch(handler(
            "caps.kv_put('tenant-a/count', '99'); return (500, 'boom')"), sandbox)
        self.assertEqual(out2.status, 500)
        self.assertFalse(out2.committed)
        self.assertEqual(sandbox.kv.get("tenant-a/count"), "2")

    def test_no_grants_no_kv_no_secret_no_log(self):
        sandbox = TenantSandbox(
            "tenant-a", grants=set(), kv={"k": "v"},
            secrets={"api-key": "supersecretvalue"}, limits=FAST)
        source = handler("""
            return "kv=" + str(caps.kv_get("k")) + " secret=" + str(caps.secret("api-key")) + " log=" + str(caps.log("x"))
        """)
        out = self.dispatch(source, sandbox)
        self.assertEqual(out.status, 200, out.body)
        self.assertIn("kv=None", out.body)
        self.assertIn("secret=None", out.body)
        self.assertIn("log=False", out.body)
        self.assertNotIn("supersecretvalue", out.body)

    def test_secret_redaction_and_transform_refusal(self):
        secret = "correct-horse-battery"
        sandbox = TenantSandbox(
            "tenant-a", grants={"secret", "log"}, secret_names={"api-key"},
            secrets={"api-key": secret, "other": "ungranted-secret-value"},
            limits=FAST)
        # Verbatim echo is redacted; ungranted secret is absent.
        out = self.dispatch(handler("""
            value = caps.secret("api-key")
            other = caps.secret("other")
            caps.log("using " + value)
            return "echo=" + value + " other=" + str(other)
        """), sandbox)
        self.assertEqual(out.status, 200, out.body)
        self.assertNotIn(secret, out.body)
        self.assertIn("[REDACTED]", out.body)
        self.assertIn("other=None", out.body)
        self.assertNotIn(secret, " ".join(out.logs))
        # Transformed echo (reversed / base64 / fragment) fails closed.
        for transform in ("value[::-1]",
                          "__import__('base64').b64encode(value.encode()).decode()",
                          "value[:8]"):
            out = self.dispatch(handler(f"""
                value = caps.secret("api-key")
                return "leak=" + {transform}
            """), sandbox)
            self.assertEqual(out.status, 502, transform)
            self.assertEqual(out.killed_reason, "transform")
            self.assertNotIn(secret, out.body)

    def test_fetch_mediated_only_with_grant_and_allowlist(self):
        calls = []

        def fetcher(url):
            calls.append(url)
            return 200, "upstream-body"

        source = handler("""
            result = caps.fetch("https://api.example.com/data")
            return "fetch=" + str(result)
        """)
        # Granted + allowlisted: host fetcher runs, worker has no socket.
        sandbox = TenantSandbox("tenant-a", grants={"fetch"},
                                fetch_hosts={"api.example.com"},
                                fetcher=fetcher, limits=FAST)
        out = self.dispatch(source, sandbox)
        self.assertEqual(out.status, 200, out.body)
        self.assertIn("upstream-body", out.body)
        self.assertEqual(calls, ["https://api.example.com/data"])
        # Not allowlisted / private / http / userinfo: fetcher never runs.
        for url in ("https://evil.example.com/", "https://169.254.169.254/latest",
                    "http://api.example.com/", "https://user@api.example.com/",
                    "https://api.example.com:8443/", "https://0x7f.0.0.1/"):
            calls.clear()
            bad = handler(f"return 'fetch=' + str(caps.fetch({url!r}))")
            out = self.dispatch(bad, sandbox)
            self.assertEqual(out.status, 200, url)
            self.assertIn("fetch=None", out.body, url)
            self.assertEqual(calls, [], url)
        # No grant: denied even though a fetcher exists.
        sandbox2 = TenantSandbox("tenant-a", grants=set(),
                                 fetch_hosts={"api.example.com"},
                                 fetcher=fetcher, limits=FAST)
        calls.clear()
        out = self.dispatch(source, sandbox2)
        self.assertIn("fetch=None", out.body)
        self.assertEqual(calls, [])

    def test_tenant_isolation_and_fresh_worker(self):
        counter = handler("""
            global_seen = globals().get("seen", 0) + 1
            globals()["seen"] = global_seen
            return "seen=" + str(global_seen) + " kv=" + str(caps.kv_get("shared"))
        """)
        a = TenantSandbox("tenant-a", grants={"kv_read"}, kv_read_prefix="",
                          kv={"shared": "a-value"}, limits=FAST)
        b = TenantSandbox("tenant-b", grants={"kv_read"}, kv_read_prefix="",
                          kv={"shared": "b-value"}, limits=FAST)
        out_a1 = self.dispatch(counter, a)
        out_a2 = self.dispatch(counter, a)
        out_b = self.dispatch(counter, b)
        self.assertIn("seen=1", out_a1.body)
        self.assertIn("seen=1", out_a2.body)  # fresh worker, no warm state
        self.assertIn("kv=a-value", out_a1.body)
        self.assertIn("kv=b-value", out_b.body)

    def test_handler_error_and_invalid_response(self):
        out = self.dispatch(handler("raise RuntimeError('secret-ish detail')"))
        self.assertEqual(out.status, 502)
        self.assertNotIn("secret-ish", out.body)
        out = self.dispatch(handler(
            "return {'status': 200, 'body': 'x', 'headers': {'Content-Length': '999'}}"))
        self.assertEqual(out.status, 502)
        out = self.dispatch(handler(
            "return {'status': 200, 'body': 'x', 'headers': {'X-Test': 'a\\r\\nInjected: 1'}}"))
        self.assertEqual(out.status, 502)


if __name__ == "__main__":
    unittest.main(verbosity=2)
