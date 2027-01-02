# Changelog

## [Unreleased]

## [0.1.2] - 2027-01-02

### Changed

- Workspace toolchain pin moved from Blood 0.0.29 to Blood 0.0.30; package patch version bumped for the 0.0.30 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.1.1] - 2027-01-01

### Changed

- Workspace toolchain pin moved from Blood 0.0.28 to Blood 0.0.29; package patch version bumped for the 0.0.29 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.1.0] - 2027-01-01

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

- Isolate model: per-request `Context`, capability `Grants`
  (KvRead, KvWrite, Fetch, Log, Secret), `Limits` with body/response
  ceilings, op budget, and deadline.
- Gated host calls: `kv_get`, `kv_put`, `secret_get`, `log_line`,
  `fetch_stub`, with counted denials.
- Cold/warm lifecycle with `evict`; store persists per isolate only.
- `edge_handle` wasm32 export; DESIGN.md feasibility research with
  measured cold-start numbers.

### Honest limits

- A per-request isolate policy and budget model, not proof of
  isolation and not an isolate runtime: Blood provides no
  scheduler, tenant registry, routing, snapshot/restore, or
  sockets here, so a host process must own instances, timers,
  and networking and actually enforce the declared grants,
  scopes, budgets, and deadlines. `fetch_stub` is deliberately
  a stub proving the grant+scope gate, not a network fetch.
  One thread per wasm module caps per-request CPU to one core.
  Nothing here is audited or certified.

Tested with Blood toolchain 0.0.28.
