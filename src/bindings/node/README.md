# ncmesh for Node.js and Electron

The private `@normacore/mesh-node` package loads the Rust Node-API addon.
Build it from the repository root with Node.js 18 or later, Rust 1.99 or
later, CMake and a C11 compiler.

```sh
cargo build --locked -p mesh-napi
node --test src/bindings/node/test.mjs
```

Use `src/bindings/node/index.mjs` for ES modules or
`require('./src/bindings/node')` for CommonJS. See the
[TypeScript declarations](index.d.ts) for the API.

Use `connectTunnel(tunnel.normfsListenAddr)` or
`connectTunnel(tunnel.webListenAddr)` for a local `net.Socket` with
`TCP_NODELAY` enabled. For framed messages, group header and payload writes
with `socket.cork()` and `socket.uncork()`.
