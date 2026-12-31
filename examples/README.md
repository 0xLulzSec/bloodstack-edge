# Examples

`blood run` in the package root is the runnable example: a counter
handler behind KvRead/KvWrite/Log grants, showing cold then warm
dispatch, followed by cold-isolate vs warm-dispatch timing over
20,000 rounds.

For the wasm shape, build the exported handler and call it from any
wasm runtime:

```sh
blood build bloodstack_edge.edge_handle -o edge.wasm \
    --emit cdylib --target wasm32-unknown-unknown
```

The host allocates request and response buffers with `blood_alloc`,
writes the request path, calls `edge_handle(req_ptr, req_len,
out_ptr, out_cap)`, and reads back `status:body` text.
