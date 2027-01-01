# bloodstack-edge

Edge isolates for Blood: a per-request handler model with capability
grants, resource budgets, and cold/warm isolate lifecycle, designed
to map onto freestanding wasm32 instances. The Blood package is pure
Blood with no dependencies; `sandbox/` is the real enforcement host
(Linux namespaces + seccomp + rlimits, Python stdlib only) that runs
each tenant handler in a fresh isolated worker process.

## Model

- **Isolate** — one tenant's warm instance, owned by the host:
  grant template, destination scope, limits, a key/value store
  that persists across its requests, host-held secrets, and
  cold-start counters. The handler never receives the isolate.
- **Context** — created fresh for every dispatch: tenant and
  generation binding, request id, grants, scope, deadline, op
  budget, scratch space, and log buffer. Nothing per-request leaks
  into the next request.
- **Capability grants** — `KvRead`, `KvWrite`, `Fetch`, `Log`, and
  `Secret` bits issued per request, plus a destination `Scope`
  (fetch hosts, secret names, KV key prefixes; deny-all by
  default). Handlers reach the outside world only through gated
  calls (`kv_get`, `kv_get_versioned`, `kv_put`, `kv_put_ttl`,
  `kv_cas`, `kv_increment`, `kv_delete`, `secret_get`, `log_line`,
  `fetch_stub`); a denied call is counted and refused plainly
  instead of trapping, and denied looks like missing.
- **Limits** — request framing refused before the handler runs
  (400/405/413), invalid or oversized responses replaced after it
  returns (502), cooperative op budget, log/KV byte ceilings, and
  a per-request deadline. Returning after the deadline was
  observed as passed is a **504 with rollback** and a cold
  isolate; returning exactly at the deadline still commits.
  `dispatch_clock` also reads the host clock after the handler
  returns, so a CPU-bound handler that never observes time
  still cannot commit late.
- **Secret redaction (defense in depth)** — verbatim secret
  values are redacted from logs, response body, and headers;
  a recognisable transform (any casing, reversed, rot13, hex,
  percent-encoding, base64 including alignment-shifted forms,
  an 8-byte fragment, or separator-drip spelling) drops the
  log line / replaces the response with 502. Secrets under
  8 bytes are refused at provisioning. This is **not** a
  guarantee against a handler that legitimately read a secret
  and deliberately encodes it arbitrarily or drips it one
  character per response — only grant `Secret` to handlers
  trusted with the value (see SECURITY.md).
- **KV prefix scope is a segment boundary** — `kv_prefix("tenant-a")`
  allows `tenant-a` and `tenant-a/...`, never the sibling
  namespaces `tenant-a2` / `tenant-abc`. Keys with `..` / `.`
  segments, `//`, or backslash refuse.
- **Header framing is strict** — token header names only, no
  folded/trimmed values, no case-variant duplicates, and
  handler-set `Content-Length` / `Transfer-Encoding` /
  hop-by-hop headers refuse (the host owns framing). 1xx, 204,
  304, and HEAD responses must have an empty body. Paths with
  `//`, dot segments, backslash, or percent-escapes decoding
  to separators/dots refuse.
- **Eviction** — `evict` drops the store and secrets, advances the
  generation, and makes the next dispatch a cold start, mirroring
  wasm instance discard.

## Consistency model

The store is per-isolate and dispatch is the unit of atomicity:
each dispatch works on a snapshot (snapshot isolation,
read-your-writes inside the request), commits atomically on a
non-5xx in-limits in-deadline response, and rolls back otherwise
(5xx, invalid response, 504). No other dispatch — and no other
isolate — ever sees uncommitted writes.

Every entry carries a version taken from the store's monotonic
revision counter. Versions are never reused: not after delete or
expiry, not after a rolled-back dispatch, not after evict.
`kv_cas(ctx, key, expected, value)` swaps only when the live
version matches (`expected == 0` creates only if absent/expired)
and reports `Swapped` / `Conflict` / `Denied` distinctly;
`kv_increment` is an atomic signed counter update that refuses
non-numeric values, underflow, and overflow without touching the
entry. `kv_put_ttl` expires an entry after 1 ms–30 days (live
while `now < expires_at`); unconditional `kv_put` clears the TTL,
while CAS and increment preserve it. Expiry is time passage, not
a handler write: dispatch sweeps expired entries before
snapshotting and before committing, and rollback never
resurrects them. Full model in [DESIGN.md](DESIGN.md).

## Real isolate sandbox (`sandbox/`)

The Blood model above is policy; `sandbox/edge_sandbox.py` is
enforcement. Every dispatch runs the tenant handler (Python source
defining `handle(req, caps)`) in a **fresh worker process**:

- user/mount/network/pid/ipc/uts namespaces, `pivot_root` into a
  tmpfs root with only a read-only `/usr`, the sandbox code read-only
  at `/edge`, explicit read-only capability binds under `/cap/<name>`,
  capped tmpfs `/tmp` + `/work`, and `/dev/{null,zero,full,urandom,
  random}` — no `/proc`, no `/etc`, no host path;
- empty network namespace **and** a seccomp filter denying raw
  sockets, mount/pivot/unshare/setns, ptrace, bpf, keyctl, io_uring
  and module loading; all capabilities dropped, `no_new_privs`,
  cleared environment (no secrets in env/argv);
- rlimits (address space, CPU, file size, open files, stack,
  core=0, process count) plus a host wall-clock deadline and output
  caps — on overrun the host SIGKILLs the process group and the pid
  namespace tears down every descendant. A cooperative fuel counter
  is the inner layer; the kill is the boundary;
- capabilities are explicit and host-mediated: the worker receives
  only the KV snapshot under the granted read prefix and only granted
  secret values; mutations are re-validated host-side and committed
  only on a non-5xx in-limits response; `caps.fetch(url)` is a host
  intent (grant + exact host allowlist + https/443 + non-private
  literal, operator-supplied fetcher — no built-in network fetch);
  filesystem access exists only as operator-configured read-only
  binds. Secret values are redacted from body/headers/logs and
  recognisable transforms refuse with 502, mirroring the Blood model;
- **fail closed**: if namespaces/mounts/seccomp are unavailable the
  handler does not run (503). There is no unsandboxed fallback.

`SandboxPolicy` in `sandbox.blood` mirrors the host limits so Blood
and Python hosts validate the same bounds. Residuals are stated in
DESIGN.md (no cgroup aggregate memory cap, uid 0 inside the user
namespace with zero capabilities, granted-secret exfiltration by
arbitrary encoding).

```python
from edge_sandbox import TenantSandbox
sandbox = TenantSandbox("tenant-a", grants={"kv_read", "kv_write"},
                        kv_read_prefix="tenant-a",
                        kv_write_prefix="tenant-a")
out = sandbox.dispatch(handler_source, {"method": "GET", "path": "/"})
# out.status / out.body / out.committed / out.killed_reason
```

## Install

No release tag exists yet for this package (local development version 0.1.1), so there is no pinned `blood pkg add github:…@vX.Y.Z` install to copy today. Clone the repository next to your project and vendor it as a path dependency in `package.blood`:

```blood
Dep { name: "bloodstack_edge", source: .Path { path: "../bloodstack-edge" }, caps: [], allow_ffi: true }
```

Path dependencies must be workspace members: put a `workspace.blood`
at the common ancestor of your project and the clone, declaring both
(a bare `../bloodstack-edge` path dependency without it is refused by the
toolchain):

```blood
Workspace {
    members: ["app", "bloodstack-edge"]
    toolchain: "0.0.29"
}
```

That is, `app/` (your project; replace `app` with its directory name)
sits next to `bloodstack-edge/` under that ancestor, and the `Dep` above goes in
`app/package.blood`. If your layout differs, adjust the member names
and the `Dep` path together so both still resolve to workspace members.

The manifest declares FFI (`ffi:`), so the dependency edge needs `allow_ffi: true`.

## Use

```blood
namespace bloodstack_edge

fn handler(mut ctx: Context, req: Request) -> Response {
    let next = kv_increment(mut ctx, "count", 1)
    if next is .Some(n) {
        return Response.text(200, "count=${n}")
    }
    Response.text(403, "kv increment denied")
}

let grants = Grants.none().with(Capability.KvRead).with(Capability.KvWrite)
let iso = Isolate.new("tenant-a", grants)
iso.with_scope(Scope.none().kv_prefix(""))   // grant bits alone deny
let out = dispatch(mut iso, Request.new("GET", "/count", ""), 0, handler)
// out.response.status == 200, out.cold_start == true on first
// dispatch, out.committed == true, out.timed_out == false
```

A tenant handler must live in another package, where the `priv`
fields of `Context`/`Isolate`/`Grants`/`Scope` are sealed;
handlers written inside this namespace are host code.

## Framing and wasm

Host and isolate exchange structured, length-prefixed frames —
never ad-hoc concatenation:

```
EDGE/1 REQ <METHOD> <path> <body_bytes> <header_count>\n
<name>: <value>\n            (header_count lines)
<body: exactly body_bytes bytes>

EDGE/1 RES <status> <body_bytes> <header_count>\n
<name>: <value>\n            (header_count lines)
<body: exactly body_bytes bytes>
```

`encode_request_frame` / `decode_request_frame` /
`encode_response_frame` / `decode_response_frame` implement the
codec with strict decoding (canonical lengths, exact byte counts,
duplicate/injected headers refused; body ≤ 16 MiB, ≤ 64 headers).

`edge_handle` is exported for wasm32: one request frame in, one
response frame out, through the same dispatch path. A malformed
frame or invalid UTF-8 is a framed 400; there is no legacy
path-only form.

```sh
blood build bloodstack_edge.edge_handle -o edge.wasm \
    --emit cdylib --target wasm32-unknown-unknown
```

See [DESIGN.md](DESIGN.md) for the feasibility research, what
Blood provides today, and what a production host still has to own.
Cold-start numbers there predate the capability-gate rewrite and
are marked for re-measurement before quoting.

## Run

```sh
blood test --release   # 38 tests: grants, scope, CAS/TTL/increment,
                       # deadline 504, framing, isolation, eviction,
                       # sandbox policy bounds
python3 -m unittest discover -s sandbox -v
                       # 19 tests: real escape attempts (outside-file
                       # read, network/DNS, mount/namespace escape,
                       # infinite loop, memory/output/fork bombs)
                       # against the namespace sandbox; skips with a
                       # printed reason only where the host cannot
                       # create user namespaces
cd examples && blood run --release   # counter, CAS+TTL session,
                                     # frame, cold vs warm timing
```

## License

MIT
