# Changelog

## Unreleased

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
