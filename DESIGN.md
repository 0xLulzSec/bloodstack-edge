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
  committed back only on a non-5xx, in-limits response; a 5xx or
  invalid response rolls back to the pre-dispatch store and leaves
  the isolate cold. Snapshotting costs a store/secrets copy per
  dispatch — the wasm shape avoids it by keeping both host-side
  behind imports.
- Capability calls (`kv_get`, `kv_put`, `secret_get`, `log_line`,
  `fetch_stub`) check, in order: active context, deadline, grant
  bit, destination scope, then charge the op budget. Denied and
  missing are indistinguishable (no existence oracle); denials are
  counted and spend no budget. Scope defaults to deny-all
  (`Scope.none`): fetch hosts, secret names, and KV key prefixes
  are opted in per isolate; `Scope.unrestricted` is the explicit
  escape hatch. Known secret values are redacted from logs,
  response body, and response headers; log lines are escaped to
  one printable line.
- `Limits` — method/path/header/body framing refused before the
  handler runs (400/405/413, without warming the isolate), invalid
  or oversized responses replaced after it returns (502), op
  budget, log/KV byte ceilings, and a deadline. The deadline is
  cooperative: capability calls refuse once the observed host time
  (`Context.observe_time`, monotonic) passes it. Hard CPU
  preemption is a host concern (fuel or epoch interruption in the
  wasm runtime); the op budget is the cooperative layer.
- `evict` — drops the store and the secrets, advances the
  generation so pre-evict contexts are stale, and forces the next
  dispatch cold, mirroring instance discard.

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
