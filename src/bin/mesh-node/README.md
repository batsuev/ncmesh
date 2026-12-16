# mesh-node

Run a peer with a persistent identity. Each peer needs its own state directory.
Keep the seed and two-key contacts private. For one-way pairing, start
the target with `run --print-invite` and deliver the printed URI privately
to the caller for `run --connect`. Anyone holding the URI can use an active
invitation. The same URI works again if you reactivate that identity.

The example below preconfigures both peers with private contact files.

## Run two peers on loopback

From the repository root, build the binaries and generate two identities.

```sh
cargo build --locked -p mesh-node -p mesh-relay
./target/debug/mesh-node keygen --state-dir target/demo/a --out-contact target/demo/a.contact
./target/debug/mesh-node keygen --state-dir target/demo/b --out-contact target/demo/b.contact
```

Open two terminals at the repository root. Start the first peer in one.

```sh
./target/debug/mesh-node run --state-dir target/demo/a \
  --listen 127.0.0.1:47611 \
  --peer target/demo/b.contact@127.0.0.1:47612 --send-message "hello from A"
```

Start the second in the other terminal.

```sh
./target/debug/mesh-node run --state-dir target/demo/b \
  --listen 127.0.0.1:47612 \
  --peer target/demo/a.contact@127.0.0.1:47611 --send-message "hello from B"
```

Look for `transport=Direct(...)` and incoming `MESSAGE` lines on both peers.
Press Ctrl+C in each terminal when finished. The example uses disposable
state under `target/`, which Cargo can clean.

Use `--observe-paths` with `run` to add `PATH active` and `PATH closed`
lines. A confirmed TCP reconnection can refresh the active path without a
change of relay. See the [handover checks](../../sim/README.md#tcp-handover).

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
