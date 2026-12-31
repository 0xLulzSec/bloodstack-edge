# Examples

`blood run --release` in this directory is the runnable example:
a handler behind KvRead/KvWrite/Log grants with the KV prefix
scoped in, showing an atomic `kv_increment` counter (cold then
warm dispatch), a TTL write followed by a versioned read and CAS
swap, one EDGE/1 request frame, and cold-isolate vs warm-dispatch
timing over 20,000 rounds.

For the wasm shape, build the exported handler and call it from any
wasm runtime:

```sh
blood build bloodstack_edge.edge_handle -o edge.wasm \
    --emit cdylib --target wasm32-unknown-unknown
```

The host allocates request and response buffers with `blood_alloc`,
writes one EDGE/1 request frame
(`EDGE/1 REQ GET /count 0 0\n` plus any header lines and body),
calls `edge_handle(req_ptr, req_len, out_ptr, out_cap)`, and reads
back one EDGE/1 response frame. The return value is the full frame
length, so a short output buffer is detectable truncation. A
malformed frame is a framed 400; there is no legacy path-only form.
