# mesh-node

Run a peer with a persistent identity. Each peer needs its own state directory.
Keep the seed file private. The public key can be shared with another peer.

## Run two peers on loopback

From the repository root, build the binaries and generate two identities.

```sh
cargo build --locked -p mesh-node -p mesh-relay
./target/debug/mesh-node keygen --state-dir target/demo/a --out-pub target/demo/a.pub
./target/debug/mesh-node keygen --state-dir target/demo/b --out-pub target/demo/b.pub
```

Open two terminals at the repository root. Start the first peer in one.

```sh
./target/debug/mesh-node run --state-dir target/demo/a \
  --listen 127.0.0.1:47611 --no-default-relays \
  --peer target/demo/b.pub@127.0.0.1:47612 --send-message "hello from A"
```

Start the second in the other terminal.

```sh
./target/debug/mesh-node run --state-dir target/demo/b \
  --listen 127.0.0.1:47612 --no-default-relays \
  --peer target/demo/a.pub@127.0.0.1:47611 --send-message "hello from B"
```

Look for `transport=Direct(...)` and incoming `MESSAGE` lines on both peers.
Press Ctrl+C in each terminal when finished. The example uses disposable
state under `target/`, which Cargo can clean.

## Relay pools

`--relay pool.example:47620` and `--tcp-relay pool.example:443` can each
name multiple servers. DNS refreshes every 60 seconds. A failed lookup
keeps the previous answers in memory. Direct hints also accept hostnames.

## Try a relay

Start a relay in a third terminal.

```sh
./target/debug/mesh-relay --listen 127.0.0.1:47620
```

For each peer, remove the `@127.0.0.1:PORT` suffix from its `--peer` value
and add `--relay 127.0.0.1:47620 --relay-only`. Omit `--relay-only` on both
peers to let them probe direct paths. The [relay guide](../mesh-relay/README.md)
also covers TCP and multiple relays.
