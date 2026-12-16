# mesh-bench

Reproducible head-to-head benchmark binary comparing post-quantum,
**`mesh` (R2)** and **`mesh-relay` (relay)** against
**WireGuard (`Noise_IK` + Type-4 `ChaCha20-Poly1305`)** and **Raw Plaintext UDP**
on the same CPU and `aws-lc-sys 0.47` cryptographic backend.

## Running

```bash
cargo run --release -p mesh-bench
```

Use `--quick` for a fast CI smoke pass:

```bash
cargo run --release -p mesh-bench -- --quick
```

The benchmark measures the encoded packet length. Protobuf overhead varies
with message size, counter values, and the selected route. Run on the target
host to collect current latency and throughput numbers.

## Wire Comparison (`tcpdump` / Wireshark Inspection & Protocol Tradeoffs)

| Property | WireGuard | `mesh` + `mesh-relay` |
|---|---|---|
| **Wire identification** | 4-byte LE type | Named payload field in `Packet` |
| **Key exchange & auth** | Classical `X25519` (`Noise_IKpsk2`) | Post-quantum `ML-KEM-768` + `ML-DSA-65` (4-flight signed KEM) |
| **Record AEAD** | `ChaCha20-Poly1305` (0 B AAD) | `ChaCha20-Poly1305` (AAD covers the encoded record prefix through the sealed field length) |
| **Per-packet wire overhead** | 32 B | Up to 104 B direct, plus up to 26 B for forwarding and 1–2 B for TCP framing |
| **NAT traversal & discovery** | Static endpoint / roaming only (no built-in relay) | Tier 1 Direct UDP + Tier 2 UDP relay + Tier 3 relay-over-TCP (`TCP_NODELAY`) fallback |
| **Formal verification** | Symbolic models | Tamarin protocol models and Frama-C/WP targets for C |
