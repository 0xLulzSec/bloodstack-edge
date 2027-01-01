#!/usr/bin/env python3
"""Real per-tenant isolate sandbox for bloodstack-edge (Linux host runner).

The Blood package (edge.blood) is the policy model: grants, scope,
limits, KV snapshot/commit/rollback, secret redaction.  This module is
the enforcement host that model always said a deployment needs.  Every
dispatch runs the tenant handler in a *fresh* worker process:

* user + mount + network + pid + ipc + uts namespaces (``unshare``);
* a pivot_root into a tmpfs root containing only a read-only bind of
  ``/usr``, a read-only bind of this sandbox directory at ``/edge``,
  explicit read-only capability binds under ``/cap/<name>``, capped
  tmpfs ``/tmp`` and ``/work``, and ``/dev/{null,zero,full,urandom,
  random}``.  There is no ``/proc``, no ``/etc``, no host path;
* an empty network namespace (loopback down, no routes) *and* a
  seccomp filter denying socket/connect/bind/... plus mount, pivot,
  unshare, setns, ptrace, bpf, keyctl, io_uring, module loading and
  friends, so raw network and namespace escape fail even if one layer
  is misconfigured;
* all capabilities dropped (bounding set included), no_new_privs,
  dumpable=0, cleared environment (no secrets in env/argv);
* rlimits: address space, CPU, file size, open files, stack, core=0,
  and NPROC set to (current process count for the host uid + cap)
  because RLIMIT_NPROC is per real uid, not per sandbox;
* a host wall-clock deadline and output caps: on overrun the host
  SIGKILLs the whole process group; the pid namespace then tears down
  every descendant, including ones that called setsid;
* a cooperative Python fuel counter (line/call events in handler
  code) as the inner layer.  A handler can disable tracing, so fuel
  is never the boundary -- wall/CPU kill is.

Capabilities are explicit and host-mediated.  The worker receives only
the KV snapshot under the granted read prefix and only the secret
values whose names were granted; ungranted secrets never enter the
worker.  KV mutations are re-validated host-side (grant, segment-
boundary prefix, key shape, size/entry caps) and committed only on a
non-5xx, in-limits, in-deadline response; anything else rolls back.
Fetch never opens a socket in the worker: ``caps.fetch(url)`` raises a
fetch intent, the host validates grant + exact host allowlist +
https/443 + no userinfo + non-private literal, calls the operator-
supplied fetcher (there is deliberately no built-in network fetcher:
DNS pinning / anti-rebinding is the fetcher's job), then re-runs the
handler fresh with the result.  Filesystem access beyond the rootfs
exists only as explicit read-only binds the operator configured.

Fail closed: if namespaces/mounts/seccomp are unavailable the handler
does not run at all (503 ``sandbox_unavailable``).  There is no
unsandboxed fallback path in this module.

Known residuals (see DESIGN.md): no cgroup delegation is assumed, so
memory is capped per process, not in aggregate across forked
children; the worker uid is 0 inside its user namespace (only one uid
can be mapped without newuidmap) but with zero capabilities; a
handler legitimately granted a secret can still encode it arbitrarily
-- redaction catches verbatim and recognisable transforms only.
"""

from __future__ import annotations

import base64
import codecs
import ctypes
import dataclasses
import ipaddress
import json
import os
import re
import resource
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

__all__ = ["SandboxLimits", "Outcome", "TenantSandbox", "GRANTS"]

GRANTS = frozenset({"kv_read", "kv_write", "fetch", "log", "secret"})
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HOP_HEADERS = {
    "content-length", "transfer-encoding", "connection", "keep-alive",
    "proxy-connection", "te", "trailer", "upgrade", "host",
}
_DENIED_FS_ROOTS = ("/proc", "/sys", "/dev", "/etc")
_DENIED_FS_EXACT = {"/", "/root", "/home", "/data", "/usr", "/var", "/tmp"}
_MAX_HANDLER_BYTES = 256 * 1024
_MAX_FETCH_ROUNDS = 3


@dataclasses.dataclass(frozen=True)
class SandboxLimits:
    """Hard ceilings for one dispatch.  Bounds are validated so a host
    misconfiguration cannot silently turn the sandbox off."""

    wall_ms: int = 2000
    cpu_ms: int = 2000
    memory_bytes: int = 256 * 1024 * 1024
    fuel: int = 5_000_000
    max_output_bytes: int = 1024 * 1024
    max_response_bytes: int = 256 * 1024
    max_log_bytes: int = 64 * 1024
    max_kv_bytes: int = 1024 * 1024
    max_kv_entries: int = 1024
    max_kv_value_bytes: int = 64 * 1024
    scratch_bytes: int = 8 * 1024 * 1024
    max_processes: int = 8
    max_open_files: int = 64
    max_file_bytes: int = 8 * 1024 * 1024
    stack_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        bounds = {
            "wall_ms": (50, 30_000),
            "cpu_ms": (50, 30_000),
            "memory_bytes": (32 * 1024 * 1024, 2 * 1024 * 1024 * 1024),
            "fuel": (1_000, 500_000_000),
            "max_output_bytes": (4096, 16 * 1024 * 1024),
            "max_response_bytes": (1024, 4 * 1024 * 1024),
            "max_log_bytes": (1024, 1024 * 1024),
            "max_kv_bytes": (1024, 64 * 1024 * 1024),
            "max_kv_entries": (1, 100_000),
            "max_kv_value_bytes": (64, 1024 * 1024),
            "scratch_bytes": (1024 * 1024, 256 * 1024 * 1024),
            "max_processes": (1, 64),
            "max_open_files": (16, 1024),
            "max_file_bytes": (4096, 256 * 1024 * 1024),
            "stack_bytes": (1024 * 1024, 64 * 1024 * 1024),
        }
        for name, (lo, hi) in bounds.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
                raise ValueError(f"limit {name}={value!r} outside [{lo}, {hi}]")


@dataclasses.dataclass
class Outcome:
    status: int
    body: str = ""
    headers: dict = dataclasses.field(default_factory=dict)
    logs: list = dataclasses.field(default_factory=list)
    stdout: str = ""
    committed: bool = False
    timed_out: bool = False
    killed_reason: str | None = None  # timeout|output|memory|fuel|cpu|crash|unavailable|transform|invalid
    sandbox_unavailable: bool = False
    denied: list = dataclasses.field(default_factory=list)
    fetch_rounds: int = 0
    duration_ms: int = 0


def _prefix_allows(prefix: str | None, key: str) -> bool:
    """Segment-boundary prefix match, mirroring edge.blood Scope."""
    if prefix is None:
        return False
    if prefix == "":
        return True
    return key == prefix or key.startswith(prefix + "/")


def _valid_kv_key(key: object) -> bool:
    if not isinstance(key, str) or not key or len(key) > 512:
        return False
    if key.startswith("/") or "\\" in key or "//" in key:
        return False
    return all(seg not in ("", ".", "..") for seg in key.split("/"))


def _normalize_host(host: str) -> str:
    return host.strip().rstrip(".").lower()


def _is_private_literal(host: str) -> bool:
    """True for localhost labels and non-global IP literals (incl.
    obfuscated numeric forms that ipaddress rejects but resolvers
    accept: 0x7f.0.0.1, 0177.0.0.1, 2130706433, 127.1)."""
    h = _normalize_host(host)
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".local"):
        return True
    try:
        return not ipaddress.ip_address(h).is_global
    except ValueError:
        pass
    # Numeric-spelling IPv4: every dot label is decimal/octal/hex.
    labels = h.split(".")
    if 1 <= len(labels) <= 4 and all(
        re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", lab) for lab in labels
    ):
        return True  # refuse the spelling outright; use a DNS name
    return False


# ---------------------------------------------------------------------------
# Secret redaction (host side; mirrors edge.blood defense in depth)
# ---------------------------------------------------------------------------

def _transform_present(text: str, secret: str) -> bool:
    """Recognisable non-verbatim forms of `secret` inside `text`."""
    if not text or not secret:
        return False
    low = text.lower()
    slow = secret.lower()
    if slow in low:  # any casing (verbatim handled by caller first)
        return True
    if secret[::-1] in text or secret[::-1].lower() in low:
        return True
    if codecs.encode(secret, "rot_13") in text:
        return True
    raw = secret.encode()
    compact = re.sub(r"[\s:\-_]", "", low)
    if raw.hex() in compact:
        return True
    if urllib.parse.quote(secret, safe="").lower() in low:
        return True
    for shift in range(3):  # base64 incl. alignment-shifted forms
        enc = base64.b64encode(b"\x00" * shift + raw).decode()
        frag = enc[(shift * 8 + 5) // 6:] if shift else enc
        if len(frag) >= 8 and frag.rstrip("=") in text:
            return True
        enc_url = base64.urlsafe_b64encode(b"\x00" * shift + raw).decode()
        frag_url = enc_url[(shift * 8 + 5) // 6:] if shift else enc_url
        if len(frag_url) >= 8 and frag_url.rstrip("=") in text:
            return True
    # Any 8-byte fragment of the secret (drip exfiltration).
    for i in range(len(secret) - 7):
        if secret[i:i + 8] in text:
            return True
    # Separator drip: alphanumerics only, secret spelled with junk between.
    stripped_text = re.sub(r"[^A-Za-z0-9]", "", text).lower()
    stripped_secret = re.sub(r"[^A-Za-z0-9]", "", secret).lower()
    if len(stripped_secret) >= 8 and stripped_secret in stripped_text:
        return True
    return False


def _redact_verbatim(text: str, secrets: list) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


# ---------------------------------------------------------------------------
# Host side
# ---------------------------------------------------------------------------

class TenantSandbox:
    """One tenant's isolate: grants/scope/secrets/KV owned by the host,
    a fresh sandboxed worker process per dispatch."""

    def __init__(
        self,
        tenant: str,
        grants=(),
        *,
        kv_read_prefix: str | None = None,
        kv_write_prefix: str | None = None,
        secret_names=(),
        fetch_hosts=(),
        fs_readonly=(),
        secrets: dict | None = None,
        kv: dict | None = None,
        fetcher=None,
        limits: SandboxLimits | None = None,
        unshare_bin: str = "unshare",
        python_bin: str = "/usr/bin/python3",
    ) -> None:
        if not _TENANT_RE.match(tenant or ""):
            raise ValueError(f"invalid tenant name {tenant!r}")
        self.tenant = tenant
        self.grants = frozenset(grants)
        unknown = self.grants - GRANTS
        if unknown:
            raise ValueError(f"unknown grants {sorted(unknown)}")
        self.kv_read_prefix = kv_read_prefix
        self.kv_write_prefix = kv_write_prefix
        self.secret_names = frozenset(secret_names)
        self.fetch_hosts = frozenset(_normalize_host(h) for h in fetch_hosts)
        self.fetcher = fetcher
        self.limits = limits or SandboxLimits()
        self.unshare_bin = unshare_bin
        self.python_bin = python_bin
        self.secrets = dict(secrets or {})
        for name, value in self.secrets.items():
            if not isinstance(value, str) or len(value.encode()) < 8:
                raise ValueError(f"secret {name!r} under 8 bytes refused")
        self.kv = dict(kv or {})
        self.fs_readonly = [self._validate_fs_grant(p) for p in fs_readonly]
        guest_names = [g for _, g in self.fs_readonly]
        if len(set(guest_names)) != len(guest_names):
            raise ValueError("duplicate fs_readonly guest names")

    @staticmethod
    def _validate_fs_grant(path: str) -> tuple:
        real = os.path.realpath(path)
        if not os.path.exists(real):
            raise ValueError(f"fs_readonly path does not exist: {path!r}")
        if real in _DENIED_FS_EXACT or any(
            real == r or real.startswith(r + "/") for r in _DENIED_FS_ROOTS
        ):
            raise ValueError(f"fs_readonly path refused: {path!r}")
        guest = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(real.rstrip("/")))
        if not guest or guest in (".", ".."):
            raise ValueError(f"fs_readonly path has no usable name: {path!r}")
        return (real, guest)

    # -- public -----------------------------------------------------------

    def dispatch(self, handler_source: str, request: dict) -> Outcome:
        started = time.monotonic()
        outcome = self._dispatch(handler_source, request or {})
        outcome.duration_ms = int((time.monotonic() - started) * 1000)
        return outcome

    def _dispatch(self, handler_source: str, request: dict) -> Outcome:
        if not isinstance(handler_source, str) or len(handler_source.encode()) > _MAX_HANDLER_BYTES:
            return Outcome(413, "handler too large", killed_reason="invalid")
        method = str(request.get("method", "GET")).upper()
        path = str(request.get("path", "/"))
        body = request.get("body", "")
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} \
                or not path.startswith("/") or "\\" in path or "//" in path \
                or not isinstance(body, str) or len(body.encode()) > self.limits.max_response_bytes:
            return Outcome(400, "bad request framing", killed_reason="invalid")
        req = {"method": method, "path": path, "body": body,
               "headers": dict(request.get("headers") or {})}

        fetch_results: list = []
        denied: list = []
        for round_no in range(_MAX_FETCH_ROUNDS + 1):
            payload = self._payload(handler_source, req, fetch_results)
            kind, data = self._run_worker(payload)
            if kind == "fetch":
                if round_no == _MAX_FETCH_ROUNDS:
                    return Outcome(502, "fetch round limit", denied=denied,
                                   fetch_rounds=round_no, killed_reason="invalid")
                result, fetch_denied = self._mediate_fetch(str(data.get("url", "")))
                if fetch_denied:
                    denied.append("fetch")
                fetch_results.append(result)
                continue
            outcome = self._finish(kind, data, denied)
            outcome.fetch_rounds = round_no
            return outcome
        return Outcome(502, "fetch round limit", killed_reason="invalid")  # unreachable

    def _payload(self, handler_source: str, req: dict, fetch_results: list) -> dict:
        kv_snapshot = {}
        if "kv_read" in self.grants and self.kv_read_prefix is not None:
            kv_snapshot = {k: v for k, v in self.kv.items()
                           if _prefix_allows(self.kv_read_prefix, k)}
        granted_secrets = {}
        if "secret" in self.grants:
            granted_secrets = {n: self.secrets[n] for n in self.secret_names
                               if n in self.secrets}
        return {
            "tenant": self.tenant,
            "handler_source": handler_source,
            "request": req,
            "grants": sorted(self.grants),
            "kv_read_prefix": self.kv_read_prefix,
            "kv_write_prefix": self.kv_write_prefix,
            "kv": kv_snapshot,
            "secrets": granted_secrets,
            "fetch_results": fetch_results,
            "fuel": self.limits.fuel,
            "max_log_bytes": self.limits.max_log_bytes,
        }

    def _mediate_fetch(self, url: str) -> tuple:
        """Host-side fetch gate.  Returns (result_for_handler, denied)."""
        denied = ({"denied": True, "status": 0, "body": ""}, True)
        if "fetch" not in self.grants or self.fetcher is None:
            return denied
        try:
            parts = urllib.parse.urlsplit(url)
            port = parts.port
        except ValueError:
            return denied
        host = _normalize_host(parts.hostname or "")
        if parts.scheme != "https" or not host or parts.username or parts.password \
                or port not in (None, 443) or host not in self.fetch_hosts \
                or _is_private_literal(host):
            return denied
        try:
            status, body = self.fetcher(url)
        except Exception:
            return {"denied": False, "status": 502, "body": ""}, False
        if not isinstance(status, int) or not isinstance(body, str) \
                or len(body.encode()) > self.limits.max_response_bytes:
            return {"denied": False, "status": 502, "body": ""}, False
        return {"denied": False, "status": status, "body": body}, False

    def _finish(self, kind: str, data: dict, denied: list) -> Outcome:
        secrets = list(self.secrets.values())
        if kind == "unavailable":
            return Outcome(503, "sandbox unavailable; handler not run",
                           sandbox_unavailable=True, killed_reason="unavailable",
                           denied=denied)
        if kind == "timeout":
            return Outcome(504, "handler deadline exceeded; worker killed",
                           timed_out=True, killed_reason="timeout", denied=denied)
        if kind in ("output", "memory", "fuel", "cpu", "crash", "handler_error", "processes"):
            status = 504 if kind in ("fuel", "cpu") else 502
            return Outcome(status, f"worker terminated: {kind}",
                           timed_out=kind in ("fuel", "cpu"),
                           killed_reason=kind, denied=denied)
        if kind != "ok":
            return Outcome(502, "worker protocol failure", killed_reason="crash",
                           denied=denied)

        denied = denied + [str(d) for d in data.get("denied", [])][:64]
        logs = []
        log_bytes = 0
        for line in data.get("logs", [])[:256]:
            if not isinstance(line, str):
                continue
            line = line.replace("\r", " ").replace("\n", " ")[:4096]
            if any(_transform_present(line, s) and s not in line for s in secrets):
                continue  # transform of a secret: drop the line
            line = _redact_verbatim(line, secrets)
            log_bytes += len(line.encode())
            if log_bytes > self.limits.max_log_bytes:
                break
            logs.append(line)
        stdout = data.get("stdout", "")
        if not isinstance(stdout, str) or any(
                _transform_present(stdout, s) and s not in stdout for s in secrets):
            stdout = ""
        stdout = _redact_verbatim(stdout, secrets)[:8192]

        resp = data.get("response") or {}
        status = resp.get("status")
        body = resp.get("body")
        headers = resp.get("headers") or {}
        if isinstance(status, bool) or not isinstance(status, int) \
                or not 100 <= status <= 599 or not isinstance(body, str) \
                or len(body.encode()) > self.limits.max_response_bytes \
                or not isinstance(headers, dict) or len(headers) > 64 \
                or (status in (204, 304) and body):
            return Outcome(502, "invalid handler response", logs=logs,
                           stdout=stdout, killed_reason="invalid", denied=denied)
        clean_headers = {}
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str) \
                    or not _HEADER_NAME_RE.match(name) \
                    or name.lower() in _HOP_HEADERS \
                    or "\r" in value or "\n" in value or len(value) > 8192:
                return Outcome(502, "invalid handler response header", logs=logs,
                               stdout=stdout, killed_reason="invalid", denied=denied)
            clean_headers[name] = value
        # Secret transforms anywhere in body/headers fail closed.
        for text in [body, *clean_headers.keys(), *clean_headers.values()]:
            for secret in secrets:
                if _transform_present(text, secret) and secret not in text:
                    return Outcome(502, "secret transform refused", logs=logs,
                                   stdout=stdout, killed_reason="transform",
                                   denied=denied)
        body = _redact_verbatim(body, secrets)
        clean_headers = {_redact_verbatim(k, secrets): _redact_verbatim(v, secrets)
                         for k, v in clean_headers.items()}

        committed = False
        if status < 500:
            ok, new_kv = self._validate_mutations(data.get("mutations") or {})
            if not ok:
                return Outcome(502, "kv mutation refused", logs=logs,
                               stdout=stdout, killed_reason="invalid", denied=denied)
            self.kv = new_kv
            committed = True
        return Outcome(status, body, clean_headers, logs, stdout,
                       committed=committed, denied=denied)

    def _validate_mutations(self, mutations: dict) -> tuple:
        if not isinstance(mutations, dict) or len(mutations) > self.limits.max_kv_entries:
            return False, self.kv
        if mutations and "kv_write" not in self.grants:
            return False, self.kv
        new_kv = dict(self.kv)
        for key, value in mutations.items():
            if not _valid_kv_key(key) or not _prefix_allows(self.kv_write_prefix, key):
                return False, self.kv
            if value is None:
                new_kv.pop(key, None)
            elif isinstance(value, str) \
                    and len(value.encode()) <= self.limits.max_kv_value_bytes:
                new_kv[key] = value
            else:
                return False, self.kv
        total = sum(len(k.encode()) + len(v.encode()) for k, v in new_kv.items())
        if len(new_kv) > self.limits.max_kv_entries or total > self.limits.max_kv_bytes:
            return False, self.kv
        return True, new_kv

    # -- worker process ----------------------------------------------------

    def _run_worker(self, payload: dict) -> tuple:
        """Returns (kind, data).  kind: ok|fetch|timeout|output|memory|
        fuel|cpu|crash|handler_error|processes|unavailable."""
        limits = self.limits
        rootfs = tempfile.mkdtemp(prefix="edge-sandbox-")
        proto_r, proto_w = os.pipe()
        config = {
            "proto_fd": proto_w,
            "rootfs": rootfs,
            "tenant": self.tenant,
            "sandbox_dir": os.path.dirname(os.path.abspath(__file__)),
            "python_bin": self.python_bin,
            "fs_readonly": self.fs_readonly,
            "nproc_baseline": _count_uid_tasks(os.getuid()),
            "limits": dataclasses.asdict(limits),
        }
        cmd = [
            self.unshare_bin, "--user", "--map-root-user", "--mount",
            "--net", "--pid", "--ipc", "--uts", "--fork", "--kill-child",
            self.python_bin, "-I", os.path.abspath(__file__),
            "--launcher", json.dumps(config),
        ]
        try:
            try:
                proc = subprocess.Popen(
                    cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, pass_fds=(proto_w,),
                    start_new_session=True,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                )
            except (FileNotFoundError, PermissionError, OSError):
                return "unavailable", {}
            os.close(proto_w)
            proto_w = -1
            payload_bytes = json.dumps(payload).encode()

            def feed() -> None:
                try:
                    proc.stdin.write(payload_bytes)
                    proc.stdin.close()
                except (BrokenPipeError, OSError):
                    pass

            feeder = threading.Thread(target=feed, daemon=True)
            feeder.start()
            streams = {proc.stdout: bytearray(), proc.stderr: bytearray()}
            proto_file = os.fdopen(proto_r, "rb", buffering=0)
            proto_r = -1
            streams[proto_file] = bytearray()
            selector = selectors.DefaultSelector()
            for stream in streams:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            deadline = time.monotonic() + limits.wall_ms / 1000.0
            total = 0
            overflow = False
            timed_out = False
            process_overflow = False
            open_streams = len(streams)
            while open_streams:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                # Poll the descendant count as well as output: the
                # NPROC baseline can be inflated by unrelated host
                # processes, so the tree-size cap is enforced here.
                if _descendant_count(proc.pid) > 2 + limits.max_processes:
                    process_overflow = True
                    break
                events = selector.select(timeout=min(remaining, 0.01))
                if not events and proc.poll() is not None:
                    # Process gone; drain what is left, then stop.
                    events = [(key, selectors.EVENT_READ)
                              for key in list(selector.get_map().values())]
                    if not events:
                        break
                for key, _ in events:
                    try:
                        chunk = os.read(key.fileobj.fileno(), 65536)
                    except (BlockingIOError, OSError):
                        chunk = b""
                    if chunk:
                        total += len(chunk)
                        if total > limits.max_output_bytes:
                            overflow = True
                            break
                        streams[key.fileobj] += chunk
                    else:
                        selector.unregister(key.fileobj)
                        open_streams -= 1
                if overflow:
                    break
            if timed_out or overflow or process_overflow:
                self._kill_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._kill_group(proc)
                proc.wait(timeout=5)
            feeder.join(timeout=1)
            selector.close()
            proto_bytes = bytes(streams[proto_file])
            stderr_text = bytes(streams[proc.stderr]).decode("utf-8", "replace")
            for stream in streams:
                try:
                    stream.close()
                except OSError:
                    pass
            if timed_out:
                return "timeout", {}
            if overflow:
                return "output", {}
            if process_overflow:
                return "processes", {}
            if "EDGE_SANDBOX_UNAVAILABLE" in stderr_text:
                return "unavailable", {}
            if proto_bytes:
                try:
                    message = json.loads(proto_bytes.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    return "crash", {}
                if isinstance(message, dict) and message.get("kind") in (
                        "ok", "fetch", "memory", "fuel", "handler_error"):
                    return message["kind"], message
                return "crash", {}
            # No protocol message: signal death classification.
            if proc.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
                return "cpu", {}
            if proc.returncode == 125:
                return "unavailable", {}
            return "crash", {}
        finally:
            if proto_w >= 0:
                os.close(proto_w)
            if proto_r >= 0:
                os.close(proto_r)
            shutil.rmtree(rootfs, ignore_errors=True)

    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass


def _descendant_count(root_pid: int) -> int:
    """Live process-tree size under root_pid, from host /proc."""
    children: dict = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 0
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", "rb") as fh:
                stat = fh.read()
            ppid = int(stat[stat.rindex(b")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(ppid, []).append(int(entry))
    count = 0
    stack = [root_pid]
    seen = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        count += 1
        stack.extend(children.get(pid, []))
    return count


# ---------------------------------------------------------------------------
# Launcher (trusted; runs as mapped root in the new namespaces, sets up
# the rootfs, drops everything, execs the worker).  Any failure here is
# EDGE_SANDBOX_UNAVAILABLE and the handler never runs.
# ---------------------------------------------------------------------------

_MS_BIND = 4096
_MS_REMOUNT = 32
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8
_MS_REC = 1 << 14
_MS_PRIVATE = 1 << 18
_MNT_DETACH = 2


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    # prctl is variadic: without argtypes ctypes passes the seccomp
    # fprog pointer wrong and the launcher segfaults.  Pin every
    # signature we use.
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                           ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                           ctypes.c_ulong, ctypes.c_char_p]
    libc.mount.restype = ctypes.c_int
    libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
    libc.umount2.restype = ctypes.c_int
    libc.pivot_root.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    libc.pivot_root.restype = ctypes.c_int
    libc.capset.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    libc.capset.restype = ctypes.c_int
    libc.sethostname.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    libc.sethostname.restype = ctypes.c_int
    return libc


def _mount(libc, src, tgt, fstype, flags, data=None) -> None:
    rc = libc.mount(
        src.encode() if src else None, tgt.encode(),
        fstype.encode() if fstype else None, flags,
        data.encode() if data else None)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {src}->{tgt}: {os.strerror(err)}")


def _bind_ro(libc, src: str, tgt: str) -> None:
    _mount(libc, src, tgt, None, _MS_BIND | _MS_REC)
    _mount(libc, None, tgt, None,
           _MS_BIND | _MS_REMOUNT | _MS_RDONLY | _MS_NOSUID | _MS_NODEV | _MS_NOEXEC)


# Seccomp deny list: (x86_64 nr, aarch64/asm-generic nr).  Numbers from
# asm/unistd_64.h and asm-generic/unistd.h.  Default action is ALLOW;
# the namespace/rootfs/rlimit layers are the primary boundary and this
# list removes the escape and raw-network syscalls outright.
_SECCOMP_DENY = [
    (165, 40), (166, 39), (155, 41), (272, 97), (308, 268), (161, 51),
    (101, 117), (310, 270), (311, 271), (246, 104), (320, 294),
    (175, 105), (313, 273), (176, 106), (169, 142), (167, 224),
    (168, 225), (163, 89), (164, 170), (227, 112), (305, 266),
    (159, 171), (321, 280), (298, 241), (250, 219), (248, 217),
    (249, 218), (425, 425), (426, 426), (427, 427), (304, 265),
    (303, 264), (41, 198), (42, 203), (49, 200), (50, 201), (43, 202),
    (288, 242), (44, 206), (46, 211), (307, 269), (45, 207), (47, 212),
    (299, 243), (53, 199), (54, 208), (55, 209), (48, 210), (133, None),
    (259, 33), (179, 60), (135, 92), (105, 146), (106, 144), (113, 145),
    (114, 143), (117, 147), (119, 149), (122, 151), (123, 152),
    (126, 91), (157, 167), (172, None), (173, None), (154, None),
    (153, 58), (212, 18), (180, 42), (174, None), (177, None),
    (178, None), (156, None), (239, 236), (238, 237), (237, 235),
    (256, 238), (279, 239), (300, 262), (428, 428), (429, 429),
    (430, 430), (431, 431), (432, 432), (433, 433), (442, 442),
    (444, 444), (323, 282),
]
_AUDIT_ARCH = {"x86_64": (0xC000003E, 0), "aarch64": (0xC00000B7, 1)}


def _install_seccomp(libc) -> None:
    import platform
    machine = platform.machine()
    if machine not in _AUDIT_ARCH:
        raise OSError(f"seccomp: unsupported arch {machine!r}; refusing to run")
    arch, column = _AUDIT_ARCH[machine]
    denied = sorted({pair[column] for pair in _SECCOMP_DENY
                     if pair[column] is not None})
    # BPF: validate arch, load nr, deny-list -> EPERM, else ALLOW.
    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ_K = 0x15
    BPF_RET_K = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO_EPERM = 0x00050000 | 1
    insns = [
        (BPF_LD_W_ABS, 0, 0, 4),                    # arch
        (BPF_JMP_JEQ_K, 1, 0, arch),                # match -> skip kill
        (BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM),  # foreign/compat arch
        (BPF_LD_W_ABS, 0, 0, 0),                    # nr
    ]
    # Layout: [arch check][nr load][one JEQ per denied nr][RET EPERM]
    # [RET ALLOW].  A match jumps to RET EPERM; a miss falls through
    # to the next comparison, and the last miss jumps over RET EPERM
    # to RET ALLOW (jf=1 only on the final comparison).
    if len(denied) > 250:
        raise OSError("seccomp program too large")
    for i, nr in enumerate(denied):
        jt = len(denied) - i - 1
        jf = 1 if i == len(denied) - 1 else 0
        insns.append((BPF_JMP_JEQ_K, jt, jf, nr))
    insns.append((BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM))
    insns.append((BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))

    class SockFilter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                    ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(SockFilter))]

    program = (SockFilter * len(insns))(*[SockFilter(*i) for i in insns])
    fprog = SockFprog(len(insns), program)
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl no_new_privs: {os.strerror(err)}")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
                  ctypes.addressof(fprog), 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl seccomp: {os.strerror(err)}")


def _drop_capabilities(libc) -> None:
    PR_CAPBSET_DROP = 24
    for cap in range(0, 64):  # bounding set; unknown caps error, ignored
        libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)

    class CapHeader(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class CapData(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32),
                    ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    header = CapHeader(0x20080522, 0)  # _LINUX_CAPABILITY_VERSION_3
    data = (CapData * 2)()
    if libc.capset(ctypes.addressof(header), ctypes.addressof(data)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"capset: {os.strerror(err)}")
    PR_SET_DUMPABLE = 4
    libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)


def _count_uid_tasks(host_uid: int) -> int:
    """Host-side RLIMIT_NPROC baseline: NPROC counts threads of the
    real uid across the whole host, so the cap is baseline + budget.
    Counted on the host because the launcher has no /proc after
    pivot_root and uids are unmapped inside the user namespace."""
    count = 0
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 1024
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            if os.stat(f"/proc/{entry}").st_uid != host_uid:
                continue
            count += max(1, len(os.listdir(f"/proc/{entry}/task")))
        except OSError:
            pass
    return count


def _launcher(config: dict) -> int:
    try:
        libc = _libc()
        limits = config["limits"]
        root = config["rootfs"]
        _mount(libc, None, "/", None, _MS_REC | _MS_PRIVATE)
        _mount(libc, "tmpfs", root, "tmpfs", _MS_NOSUID | _MS_NODEV,
               "size=16777216,mode=755")
        for name in ("usr", "dev", "tmp", "work", "edge", "cap", ".oldroot"):
            os.makedirs(f"{root}/{name}", exist_ok=True)
        # /usr read-only (python + stdlib).  noexec is *not* set here:
        # the interpreter binary must execute; nosuid/nodev still apply.
        _mount(libc, "/usr", f"{root}/usr", None, _MS_BIND | _MS_REC)
        _mount(libc, None, f"{root}/usr", None,
               _MS_BIND | _MS_REMOUNT | _MS_RDONLY | _MS_NOSUID | _MS_NODEV)
        os.symlink("usr/bin", f"{root}/bin")
        os.symlink("usr/lib", f"{root}/lib")
        os.symlink("usr/lib64", f"{root}/lib64")
        # Sandbox code (public, no secrets) read-only at /edge.
        _bind_ro(libc, config["sandbox_dir"], f"{root}/edge")
        # Explicit filesystem capability binds, read-only.
        for host_path, guest in config["fs_readonly"]:
            target = f"{root}/cap/{guest}"
            if os.path.isdir(host_path):
                os.makedirs(target, exist_ok=True)
            else:
                open(target, "w").close()
            _bind_ro(libc, host_path, target)
        _mount(libc, "tmpfs", f"{root}/dev", "tmpfs",
               _MS_NOSUID | _MS_NOEXEC, "size=1048576,mode=755")
        for dev in ("null", "zero", "full", "urandom", "random"):
            node = f"{root}/dev/{dev}"
            open(node, "w").close()
            _mount(libc, f"/dev/{dev}", node, None, _MS_BIND)
        scratch = int(limits["scratch_bytes"])
        for name in ("tmp", "work"):
            _mount(libc, "tmpfs", f"{root}/{name}", "tmpfs",
                   _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
                   f"size={scratch},mode=1777")
        try:
            libc.sethostname(b"edge-isolate", 12)
        except Exception:
            pass
        os.chdir(root)
        if libc.pivot_root(b".", b".oldroot") != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"pivot_root: {os.strerror(err)}")
        os.chdir("/")
        if libc.umount2(b"/.oldroot", _MNT_DETACH) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"umount oldroot: {os.strerror(err)}")
        os.rmdir("/.oldroot")
        # The handler is uid 0 inside its user namespace, so owner-write
        # on the tmpfs root would let it create /pwned or /cap/pwned.
        # Remount root and /dev read-only; only the capped /tmp and
        # /work tmpfs mounts stay writable.
        _mount(libc, None, "/", None, _MS_BIND | _MS_REMOUNT | _MS_RDONLY)
        _mount(libc, None, "/dev", None, _MS_BIND | _MS_REMOUNT | _MS_RDONLY)

        # Resource ceilings (inherited across exec).
        cpu_seconds = max(1, (int(limits["cpu_ms"]) + 999) // 1000)
        resource.setrlimit(resource.RLIMIT_AS,
                           (limits["memory_bytes"], limits["memory_bytes"]))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE,
                           (limits["max_file_bytes"], limits["max_file_bytes"]))
        resource.setrlimit(resource.RLIMIT_NOFILE,
                           (limits["max_open_files"], limits["max_open_files"]))
        resource.setrlimit(resource.RLIMIT_STACK,
                           (limits["stack_bytes"], limits["stack_bytes"]))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        nproc = int(config["nproc_baseline"]) + int(limits["max_processes"])
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))

        _drop_capabilities(libc)
        _install_seccomp(libc)

        os.environ.clear()
        os.environ.update({
            "PATH": "/usr/bin:/bin", "HOME": "/work", "TMPDIR": "/tmp",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
            "LANG": "C.UTF-8", "EDGE_TENANT": config["tenant"],
        })
        os.chdir("/work")
        proto_fd = int(config["proto_fd"])
        if proto_fd != 3:
            os.dup2(proto_fd, 3)
        os.set_inheritable(3, True)
        os.execv(config["python_bin"],
                 [config["python_bin"], "-I", "/edge/edge_sandbox.py", "--worker"])
        return 125  # unreachable
    except Exception as exc:  # fail closed: handler must not run
        sys.stderr.write(f"EDGE_SANDBOX_UNAVAILABLE: {type(exc).__name__}: {exc}\n")
        return 125


# ---------------------------------------------------------------------------
# Worker (trusted bootstrap; tenant handler runs here, inside the sandbox)
# ---------------------------------------------------------------------------

class _FetchIntent(Exception):
    def __init__(self, url: str) -> None:
        self.url = url


class _FuelExceeded(Exception):
    pass


class _Caps:
    """Capability surface handed to the handler.  Checks here are for
    ergonomics; the host re-validates everything that comes back."""

    def __init__(self, payload: dict) -> None:
        self.tenant = payload["tenant"]
        self._grants = set(payload["grants"])
        self._kv = dict(payload["kv"])
        self._read_prefix = payload["kv_read_prefix"]
        self._write_prefix = payload["kv_write_prefix"]
        self._secrets = dict(payload["secrets"])
        self._fetch_results = list(payload["fetch_results"])
        self._fetch_index = 0
        self.mutations: dict = {}
        self.logs: list = []
        self.denied: list = []
        self._log_bytes = 0
        self._max_log_bytes = int(payload["max_log_bytes"])

    def kv_get(self, key: str):
        if "kv_read" not in self._grants or not _prefix_allows(self._read_prefix, key):
            self.denied.append("kv_read")
            return None
        if key in self.mutations:
            return self.mutations[key]
        return self._kv.get(key)

    def kv_put(self, key: str, value: str) -> bool:
        if "kv_write" not in self._grants or not _prefix_allows(self._write_prefix, key) \
                or not _valid_kv_key(key) or not isinstance(value, str):
            self.denied.append("kv_write")
            return False
        self.mutations[key] = value
        return True

    def kv_delete(self, key: str) -> bool:
        if "kv_write" not in self._grants or not _prefix_allows(self._write_prefix, key) \
                or not _valid_kv_key(key):
            self.denied.append("kv_write")
            return False
        self.mutations[key] = None
        return True

    def secret(self, name: str):
        if "secret" not in self._grants or name not in self._secrets:
            self.denied.append("secret")
            return None
        return self._secrets[name]

    def log(self, line: str) -> bool:
        if "log" not in self._grants:
            self.denied.append("log")
            return False
        text = str(line).replace("\r", " ").replace("\n", " ")[:4096]
        self._log_bytes += len(text.encode())
        if self._log_bytes > self._max_log_bytes:
            return False
        self.logs.append(text)
        return True

    def fetch(self, url: str):
        """Returns (status, body) or None when denied.  Raises a fetch
        intent on first sight of each call site order; the host
        mediates and re-runs the handler with the result."""
        if self._fetch_index < len(self._fetch_results):
            result = self._fetch_results[self._fetch_index]
            self._fetch_index += 1
            if result.get("denied"):
                self.denied.append("fetch")
                return None
            return (result["status"], result["body"])
        raise _FetchIntent(str(url))


class _StdoutSink:
    def __init__(self, cap: int = 65536) -> None:
        self.parts: list = []
        self.size = 0
        self.cap = cap

    def write(self, text: str) -> int:
        if self.size < self.cap:
            chunk = str(text)[: self.cap - self.size]
            self.parts.append(chunk)
            self.size += len(chunk)
        return len(text)

    def flush(self) -> None:
        pass


def _worker() -> int:
    proto_fd = 3
    payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    # Handler gets no stdin and no protocol stdout: fd 0/1 -> /dev/null,
    # print() goes to a capped sink returned (redacted) to the host.
    devnull = os.open("/dev/null", os.O_RDWR)
    os.dup2(devnull, 0)
    os.dup2(devnull, 1)
    sink = _StdoutSink()
    sys.stdout = sink  # type: ignore[assignment]
    caps = _Caps(payload)
    fuel = int(payload["fuel"])
    counter = [0]

    def tracer(frame, event, arg):
        if frame.f_code.co_filename == "<tenant-handler>" \
                and event in ("line", "call"):
            counter[0] += 1
            if counter[0] > fuel:
                raise _FuelExceeded()
        return tracer

    message: dict
    try:
        namespace: dict = {"__name__": "tenant_handler"}
        code = compile(payload["handler_source"], "<tenant-handler>", "exec")
        sys.settrace(tracer)
        try:
            exec(code, namespace)
            handler = namespace.get("handle")
            if not callable(handler):
                raise TypeError("handler must define handle(req, caps)")
            result = handler(payload["request"], caps)
        finally:
            sys.settrace(None)
        if isinstance(result, str):
            result = {"status": 200, "body": result}
        elif isinstance(result, (tuple, list)) and len(result) == 2:
            result = {"status": result[0], "body": result[1]}
        if not isinstance(result, dict):
            raise TypeError("handler must return dict, (status, body), or str")
        message = {
            "kind": "ok",
            "response": {
                "status": result.get("status", 200),
                "body": result.get("body", ""),
                "headers": result.get("headers") or {},
            },
            "mutations": caps.mutations,
            "logs": caps.logs,
            "denied": caps.denied,
            "stdout": "".join(sink.parts),
        }
    except _FetchIntent as intent:
        message = {"kind": "fetch", "url": intent.url}
    except _FuelExceeded:
        message = {"kind": "fuel"}
    except MemoryError:
        message = {"kind": "memory"}
    except BaseException as exc:  # handler error: type only, no message
        message = {"kind": "handler_error", "error_type": type(exc).__name__}
    data = json.dumps(message).encode()
    view = memoryview(data)
    while view:
        written = os.write(proto_fd, view)
        view = view[written:]
    return 0


def _main(argv: list) -> int:
    if len(argv) == 3 and argv[1] == "--launcher":
        return _launcher(json.loads(argv[2]))
    if len(argv) == 2 and argv[1] == "--worker":
        return _worker()
    sys.stderr.write("usage: edge_sandbox.py --launcher <config-json> | --worker\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
