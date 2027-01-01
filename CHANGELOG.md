# Changelog

## Unreleased

- Real isolate sandbox (`sandbox/edge_sandbox.py`, Python stdlib +
  `unshare`): every dispatch runs the tenant handler in a fresh
  worker process — user/mount/network/pid/ipc/uts namespaces,
  pivot_root into a tmpfs root (read-only `/usr`, sandbox code at
  `/edge`, explicit read-only capability binds under `/cap`, capped
  `/tmp` + `/work`, no `/proc`), empty network namespace plus seccomp
  denying raw sockets and mount/namespace/ptrace/bpf/keyctl/io_uring
  escape, all capabilities dropped, `no_new_privs`, cleared
  environment, rlimits (memory/CPU/file/open-files/stack/processes),
  host wall-clock + output caps with process-group SIGKILL and
  pid-namespace teardown, cooperative fuel counter. Capabilities are
  explicit and host-mediated (KV snapshot/mutation re-validation with
  commit/rollback, granted secrets only with redaction + transform
  refusal, fetch as a host intent with grant/allowlist/https gate and
  operator-supplied fetcher, filesystem only as read-only binds).
  Fail closed: no sandbox, no execution (503), never an unsandboxed
  fallback. 19 adversarial tests prove outside-file read, network/DNS
  egress, mount/namespace escape, infinite-loop, memory, output, and
  fork bombs fail; `SandboxPolicy` in `sandbox.blood` mirrors the
  host limit bounds (+2 Blood tests, 38 total). Residuals (no cgroup
  aggregate memory cap, uid 0 in user namespace with zero
  capabilities, granted-secret arbitrary-encoding exfiltration) are
  documented in DESIGN.md/SECURITY.md.
- Integrated main v0.1.1 (package/examples version, workspace
  toolchain and CI installer moved to Blood 0.0.29 with main's
  checksum) while keeping the hardening CI pins (checkout by 40-char
  SHA, ubuntu-24.04); CI also runs the sandbox escape tests.

- Audit hardening (2026-12-31, tickets EDGE-01..06 + Rumi
  cross-check): secret redaction now fails closed on
  recognisable transforms (any casing, reversed, rot13, hex,
  percent-encoding, base64 incl. alignment-shifted, 8-byte
  fragments, separator drip) in body/headers/logs, secrets
  under 8 bytes refuse at provisioning, and redaction is
  documented as defense in depth, not a guarantee against a
  handler trusted with the raw value. KV prefix scope matches
  on a segment boundary (`tenant-a` no longer reaches
  `tenant-a2`); traversal-shaped keys refuse. Header framing
  is strict (token names, no folded values, no case-variant
  duplicates, handler-set Content-Length/Transfer-Encoding/
  hop-by-hop headers refuse, 1xx/204/304/HEAD bodies refuse)
  in dispatch and the EDGE/1 codec; paths with `//`, dot
  segments, backslash, or separator percent-escapes refuse.
  SSRF gate additionally refuses documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32,
  3fff::/20), any `localhost` label, `.local` names, and the
  NAT64 local-use /48 embedding at bit 48. Log cap counts the
  escaped line as stored; store byte accounting is cached
  O(1) instead of rescanning per put; redaction scans are
  charged to the op budget; `dispatch_clock` reads the host
  clock after the handler returns so late handlers cannot
  commit. CI added (pinned checkout, ubuntu-24.04, Blood
  0.0.28 checksum-verified).

- Audit fixes: fetch SSRF gate now expands IPv6 literals and
  unwraps mapped/compatible/translated/NAT64/6to4 embeddings
  (expanded `0:0:0:0:0:ffff:7f00:1`, `64:ff9b::a9fe:a9fe`, and
  friends refuse; only global unicast or a public embedded IPv4
  passes), mixed-radix IPv4 (`127.0x0.0.1`, `169.254.0xa9.0xfe`)
  refuses as an address spelling rather than a DNS name, invalid
  bracketed literals refuse, and a secret in a response header
  *name* is redacted and the response replaced with 502 instead
  of leaking through the name. Example compiles and runs against
  the current API (verified).

- KV consistency: per-entry versions from a monotonic store
  revision (never reused after delete/expiry/rollback/evict),
  `kv_get_versioned`, atomic `kv_cas` (`Swapped`/`Conflict`/
  `Denied`, expected 0 = create-if-absent), atomic signed
  `kv_increment` (both KV grants required; non-numeric, underflow,
  and overflow refuse untouched), `kv_delete`, and `kv_put_ttl`
  (1 ms–30 days, live while `now < expires_at`; `kv_put` clears
  TTL, CAS/increment preserve it; expiry swept at dispatch and
  commit, never resurrected by rollback). Model written out in
  DESIGN.md "Consistency model".
- Deadline: a handler returning after its deadline was observed
  as passed now answers 504 with store rollback and a cold
  isolate (outranking invalid framing and handler 5xx); exactly
  at the deadline still commits. `Outcome` gains `committed` and
  `timed_out`.
- Structured framing: EDGE/1 length-prefixed request/response
  frames with strict decoding (`encode_/decode_request_frame`,
  `encode_/decode_response_frame`). Breaking: `edge_handle` now
  takes and returns frames only — the legacy path-in /
  `status:body`-out form is refused with a framed 400.
- README and examples ported to the current API (context-only
  handler, scope opt-in, increment counter, CAS+TTL session,
  frame); test count corrected to 31.
- Capability gate hardening: handler receives only `Context` +
  `Request` (never the isolate; `priv` fields sealed), destination
  `Scope` deny-all by default (fetch hosts, secret names, KV
  prefixes), fetch SSRF gate, secret redaction, log escaping,
  request/response framing validation, and store rollback on 5xx.
- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

## 0.1.0

- Isolate model: per-request `Context`, capability `Grants`
  (KvRead, KvWrite, Fetch, Log, Secret), `Limits` with body/response
  ceilings, op budget, and deadline.
- Gated host calls: `kv_get`, `kv_put`, `secret_get`, `log_line`,
  `fetch_stub`, with counted denials.
- Cold/warm lifecycle with `evict`; store persists per isolate only.
- `edge_handle` wasm32 export; DESIGN.md feasibility research with
  measured cold-start numbers.
