# Design: edge isolates on Blood

Research notes and the honest shape of this prototype, based on the
local Blood 0.0.28 source and toolchain (`blood guide ffi`,
`bench/wasm/README.md` in the Blood tree) plus measurements taken
while building this package.

## What Blood already provides

- **Freestanding wasm32.** `blood build <entry> --emit cdylib
  --target wasm32-unknown-unknown` produces a module with exported
  memory, `blood_alloc`/`blood_free` scratch allocation, and
  `@export("name")` entry points. A `[u8]` parameter crosses the ABI
  as `(ptr, len)`. This package's handler builds to a 25 KB module
  (10.8 KB gzipped) with **zero host imports**.
- **Host capabilities as imports.** `extern service` declarations
  plus `ffi: Ffi { symbols: [...] }` and `--allow-undefined` turn
  host functions into wasm imports. That is the natural channel for
  KV, fetch, log, and secret access: the host only wires the imports
  a tenant was granted.
- **Compile-time capability discipline.** Package manifests declare
  `caps: [...]`, functions declare `needs { ... }` services, and
  roots `provide` layers. A handler that never declares a service
  cannot reach it, and the checker enforces that before any wasm
  exists. The runtime `Grants` mask in this prototype is the
  per-request counterpart for grants decided at dispatch time.
- **No mutable globals.** State across `@export` calls must be
  passed in by the caller (a `mut` state buffer) or boxed behind an
  opaque handle (`std.hot`). Warm-isolate state therefore belongs
  to the host, which is exactly where an edge platform wants it:
  the host decides what survives eviction.
- **Trap semantics fit isolate discard.** After a trap, framed
  exports reject re-entry and the instance must be discarded. An
  edge host already treats a crashed isolate as disposable; Blood
  makes reuse-after-trap impossible rather than merely unwise.

## What Blood does not provide (yet)

- **No isolate runtime.** There is no scheduler, tenant registry,
  routing, or eviction policy in Blood itself. This package models
  that layer in pure Blood (`Isolate`, `dispatch`, `evict`); a real
  deployment still needs a host process (any wasm runtime) owning
  instances, timers, and sockets.
- **No snapshot/restore.** Cold start means compile (or load a
  cached compiled module) plus instantiate plus first call. There
  is no memory-snapshot API to skip initialization.
- **One thread per module.** Wasm builds run with
  `Tasks.width() == 1`; parallelism comes from many instances, not
  threads inside one. That matches the isolate model but caps
  per-request CPU to a single core.
- **Thin WASI surface.** `wasm32-wasip1` exposes `std.sys.Stdio`
  only. On `wasm32-unknown-unknown` there is no clock either:
  `std.sys.Clock.Live` fails to link, so time, randomness, and
  networking all arrive as host imports the platform defines.
- **Stack ceiling.** The wasm shadow stack defaults to 1 MiB
  (`--wasm-stack-size` adjusts it); deep recursion in a handler is
  a trap, and a trap costs the whole instance.

## The model in this package

- `Isolate` — one tenant's warm instance, owned by the host: grant
  template, destination scope, limits, a key/value store that
  persists across its requests, host-held secrets, cold/warm
  counters, and a generation that advances on evict. All fields are
  `priv`; configuration is through host-side methods that mutate in
  place (no clone/fork constructor).
- `Context` — built fresh by every `dispatch` and deactivated when
  it returns: tenant + generation binding, request id, grants,
  scope, deadline, remaining op budget, capped scratch map, capped
  log buffer, denial counter, and snapshots of the store/secrets
  behind `priv` fields. The handler receives only `Context` and
  `Request`, never the `Isolate`. Scratch and logs die with the
  request; tests prove no leakage into the next dispatch.
- Trust boundary: a tenant handler must live in another package,
  where `priv` fields are sealed (the checker rejects even
  same-namespace reads of them). Handlers written inside this
  namespace are host code, not tenant code. The store snapshot is
  committed back only on a non-5xx, in-limits, in-deadline
  response; a 5xx, invalid response, or passed deadline (504)
  rolls back to the pre-dispatch store and leaves the isolate
  cold. Snapshotting costs a store/secrets copy per
  dispatch — the wasm shape avoids it by keeping both host-side
  behind imports.
- Capability calls (`kv_get`, `kv_get_versioned`, `kv_put`,
  `kv_put_ttl`, `kv_cas`, `kv_increment`, `kv_delete`,
  `secret_get`, `log_line`, `fetch_stub`) check, in order: active
  context, deadline, grant bit, destination scope, then charge
  the op budget. Denied and missing are indistinguishable (no
  existence oracle); grant/scope/invalid-argument denials are
  counted and spend no budget, while CAS conflict and increment
  overflow/non-numeric refusals do spend budget (probing is not
  free) and are not counted as denials. Scope defaults to
  deny-all (`Scope.none`): fetch hosts, secret names, and KV key
  prefixes are opted in per isolate; `Scope.unrestricted` is the
  explicit escape hatch. KV prefixes match on a segment
  boundary (`tenant-a` never reaches `tenant-a2`). Known secret
  values are redacted from logs, response body, and response
  headers, and recognisable transforms/fragments of a secret
  (casing, reversed, rot13, hex, percent-encoding, base64,
  8-byte windows, separator drip) fail closed — defense in
  depth against accidental or naive echo, not a guarantee
  against a trusted handler deliberately encoding a secret it
  legitimately read; log lines are escaped to one printable
  line and capped as stored, after escaping.
- `Limits` — method/path/header/body framing refused before the
  handler runs (400/405/413, without warming the isolate), invalid
  or oversized responses replaced after it returns (502), op
  budget, log/KV byte ceilings, and a deadline. The deadline is
  cooperative: capability calls refuse once the observed host time
  (`Context.observe_time`, monotonic) passes it, and a handler
  that returns after the deadline was observed as passed gets a
  504 with store rollback and a cold isolate — it outranks both
  invalid framing and a handler 5xx, while returning exactly at
  the deadline still commits. Hard CPU preemption is a host
  concern (fuel or epoch interruption in the wasm runtime); the
  op budget is the cooperative layer. `dispatch_clock` reads
  the host clock again after the handler returns, so a handler
  that never observes time still cannot commit past its
  deadline; only the host can stop a handler that never
  returns at all.
- `evict` — drops the store (values, versions, TTLs) and the
  secrets, advances the generation so pre-evict contexts are
  stale, and forces the next dispatch cold, mirroring instance
  discard. The store revision counter survives evict (below).

## Consistency model

- **Scope.** The KV store belongs to one isolate. There is no
  cross-isolate or cross-tenant visibility, and no global store;
  a shared/global KV would be a host import with its own model.
- **Atomicity unit.** One dispatch. The context holds a snapshot
  of store, versions, expiries, and revision; the handler reads
  its own writes (read-your-writes) and never sees another
  dispatch's uncommitted state (snapshot isolation). Commit is
  all-or-nothing at dispatch end: a non-5xx, in-limits,
  in-deadline response commits; a 5xx, invalid response, or
  passed deadline (504) rolls back to the pre-dispatch snapshot
  and leaves the isolate cold. Dispatches on one isolate are
  serialized by the host calling `dispatch`; this model has no
  concurrent dispatch on the same isolate, so CAS/increment
  atomicity means "check-and-write in one capability call, no
  interleaving dispatch", which is exactly the guarantee the wasm
  host must preserve when it implements these as imports.
- **Versions.** Each live entry has a version from the store's
  monotonic revision counter; every successful mutation (put,
  put_ttl, CAS swap, increment, delete) takes the next revision.
  A version is never reused for a different value — not after
  delete or expiry (no ABA), not after a rolled-back dispatch
  (the revision counter alone does not roll back, so a version a
  failed dispatch exposed cannot match a later write), and not
  after evict. Version 0 means "no live entry".
- **CAS.** `kv_cas(ctx, key, expected, value)` writes only when
  the live version equals `expected`; `expected == 0` is
  create-if-absent (absent or expired). Outcomes are distinct:
  `Swapped`, `Conflict` (entry untouched, budget spent, not a
  denial), `Denied` (grant/scope/invalid/capacity/budget). A swap
  preserves the entry's TTL. The intended loop is
  `kv_get_versioned` → compute → `kv_cas`, retrying on conflict;
  across dispatches a stale version conflicts instead of losing
  an update.
- **Increment.** `kv_increment(ctx, key, delta)` is an atomic
  signed read-modify-write returning the new value; absent or
  expired starts from 0. It requires both KvRead and KvWrite and
  both key prefixes, because the result is returned to the
  handler. Non-numeric stored values, results below 0, and
  overflow past u64 MAX refuse with the entry untouched.
  Increment preserves TTL.
- **TTL.** `kv_put_ttl(ctx, key, value, ttl_ms)` with
  1 ≤ ttl_ms ≤ 30 days; 0 and over-cap refuse rather than meaning
  "forever". Expiry is `last_observed_time + ttl_ms`; an entry is
  live while `now < expires_at` and expired at equality.
  Unconditional `kv_put` clears the TTL (whole-entry replace);
  CAS and increment preserve it. Expiry is lazy plus swept:
  capability calls treat expired as absent, dispatch sweeps the
  isolate at `now_ms` before snapshotting and sweeps the context
  before committing. Expiry is time passage, not a handler
  write — rollback never resurrects an expired entry, and an
  entry that expires during a successful request does not
  commit. The clock is the host's (`dispatch(now_ms)` plus
  monotonic `Context.observe_time`); a handler cannot move it
  backwards or extend a TTL except by writing again.
- **Delete.** `kv_delete` removes a live entry and advances the
  revision; deleting an absent/expired key returns false.
- **Capacity.** Entry-count (1024) and `max_kv_bytes` ceilings
  are checked against live entries after purging expired ones,
  so expired garbage never blocks a live write. A refused write
  leaves the entry untouched.

## Structured framing

Host↔isolate traffic is an EDGE/1 length-prefixed text frame
(`EDGE/1 REQ <METHOD> <path> <body_bytes> <header_count>`, header
lines, then exactly `body_bytes` of body; `RES` carries the
status instead of method/path). Decoding is strict: exact magic,
canonical decimal lengths, header count and body length matching
the bytes present exactly (truncation and trailing garbage both
refuse), duplicate headers refuse, header names/values pass the
same injection checks as dispatch, and caps (16 MiB body, 64
headers, 64 KiB header lines) apply before dispatch `Limits`.
The codec is structural only — an unknown method decodes and
dispatch answers 405. `edge_handle` speaks only frames: malformed
input or invalid UTF-8 is a framed 400, with no legacy path-only
fallback, and the return value still signals output truncation.

`fetch_stub` is deliberately a stub: it proves the grant+scope gate
and budget charge without pretending a network exists. The gate
accepts only https on port 443, rejects userinfo, and always denies
loopback/private/link-local/metadata targets including obfuscated
numeric forms. In the wasm shape it becomes an `extern service`
import the host implements; that host must still resolve the name,
reject private answers, and pin the resolved address at connect
time (anti-rebinding) — the textual gate here is only layer one.

## Measured cold start (this machine, Blood 0.0.28, Node V8)

Measured before the capability-gate rewrite (opaque context, scope
checks, store snapshot per dispatch); re-measure before quoting
these for the current code.

Native model (`blood run`, 20,000 rounds):

- cold isolate + dispatch: ~10–25 µs/op across runs
- warm dispatch: ~4–6 µs/op across runs

Wasm module (25 KB, zero imports, module precompiled once):

- compile: ~0.84 ms
- cold instantiate + first call: median ~0.039 ms, p95 ~1.0 ms
- warm call on a reused instance: ~10.7 µs/op (includes building a
  fresh isolate per call, since Blood keeps no mutable globals)

Read these as feasibility evidence, not platform numbers: one VM,
one runtime, no host imports wired, no TLS, no routing. The shape
is encouraging — instantiate is tens of microseconds once the
module is compiled — but a production host must still budget for
module cache misses, import wiring per tenant, and request I/O,
none of which this prototype measures.

## Path to a real host

1. Compile each tenant handler once; cache the compiled module.
2. Instantiate per tenant on first request (cold), reuse while
   warm, evict on idle or trap.
3. Wire only granted capabilities as imports; keep secrets and the
   KV store host-side, keyed by tenant.
4. Enforce wall-clock and memory ceilings in the runtime (fuel /
   epoch / memory limits); keep the op budget as the cooperative
   inner layer.
5. Pass warm state explicitly per call, or keep it entirely
   host-side behind the capability imports.
