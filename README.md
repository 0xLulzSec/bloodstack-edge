# bloodstack-edge

Edge isolates for Blood: a per-request handler model with capability
grants, resource budgets, and cold/warm isolate lifecycle, designed
to map onto freestanding wasm32 instances. Pure Blood, no
dependencies.

## Model

- **Isolate** — one tenant's warm instance: grant template, limits,
  a key/value store that persists across its requests, host-held
  secrets, and cold-start counters.
- **Context** — created fresh for every dispatch: request id,
  grants, deadline, op budget, scratch space, and log buffer.
  Nothing per-request leaks into the next request.
- **Capability grants** — `KvRead`, `KvWrite`, `Fetch`, `Log`, and
  `Secret` bits issued per request. Handlers reach the outside
  world only through gated calls (`kv_get`, `kv_put`, `secret_get`,
  `log_line`, `fetch_stub`); a denied call is counted and refused
  plainly instead of trapping.
- **Limits** — request body ceiling (413 before the handler runs),
  response ceiling (502 after it returns), cooperative op budget,
  and a per-request deadline.
- **Eviction** — `evict` drops the store and makes the next dispatch
  a cold start, mirroring wasm instance discard.

## Use

```blood
namespace bloodstack_edge

fn handler(mut ctx: Context, mut iso: Isolate, req: Request) -> Response {
    let n = kv_get(mut ctx, iso, "count") ?? "0"
    let next = (std.num.parse_u64(n) ?? 0) + 1
    if !kv_put(mut ctx, mut iso, "count", "${next}") {
        return Response.text(403, "kv write denied")
    }
    Response.text(200, "count=${next}")
}

let grants = Grants.none().with(Capability.KvRead).with(Capability.KvWrite)
let iso = Isolate.new("tenant-a", grants)
let out = dispatch(mut iso, Request.new("GET", "/count", ""), 0, handler)
// out.response.status == 200, out.cold_start == true on first dispatch
```

## Wasm

`edge_handle` is exported for wasm32: request bytes in, response
bytes out, through the same dispatch path.

```sh
blood build bloodstack_edge.edge_handle -o edge.wasm \
    --emit cdylib --target wasm32-unknown-unknown
```

The module is about 25 KB (10.8 KB gzipped) with zero host imports.
Measured on one VM under Node: compile ~0.84 ms, cold instantiate
plus first call median ~0.039 ms, warm call ~10.7 µs. See
[DESIGN.md](DESIGN.md) for the full feasibility research, what
Blood provides today, and what a production host still has to own.

## Run

```sh
blood test   # 11 tests: grants, isolation, budgets, eviction
cd examples && blood run    # demo counter plus cold vs warm dispatch timing
```

## License

MIT
