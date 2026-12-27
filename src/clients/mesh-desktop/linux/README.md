# ncmesh Linux Kernel VPN Daemon (`ncmesh-vpnd`)

Linux kernel TUN service and CLI controller reflecting the macOS `MeshTunnelExtension`
(`NEPacketTunnelProvider`) architecture on top of [`ncmesh-vpn-core`](../../shared/vpn-core/README.md)
and `ncmesh` (`src/shared/mesh/` is untouched).

## Kernel Parity with macOS

| macOS (`MeshTunnelExtension`) | Linux (`ncmesh-vpnd` + `ncmesh-vpnctl`) |
| --- | --- |
| `utunN` (`NEPacketTunnelProvider`) | `/dev/net/tun` (`IFF_TUN \| IFF_NO_PI`), 1..16 concurrent interfaces |
| `sysctl(NET_RT_DUMP)` + `getifaddrs` | `AF_NETLINK` (`RTM_GETROUTE`) + `getifaddrs` inside `ncmesh-vpn-core` |
| `NEPacketTunnelNetworkSettings` (MTU 1280, IPv6/IPv4 overlay, Exit Node + `/32` & `/128` underlay loop guard) | Pure-Rust `NETLINK_ROUTE` link/addr/route management tagged with `rtm_protocol = 99` (`RTPROT_NCMESH`), `/1` split-default Exit Node routes, dynamic `/32` & `/128` underlay bypasses via physical gateway |
| `NEDNSSettings` (`matchDomains = ["mesh"]`) | Per-interface `systemd-resolved` routing domain (`resolvectl domain <iface> ~mesh`), non-destructive fallback when `systemd-resolved` is absent |
| `NWPathMonitor` | Live `AF_NETLINK` `RTMGRP_LINK \| RTMGRP_IPV4_* \| RTMGRP_IPV6_*` path monitor triggering `notify_wake()` and gateway bypass re-sync |
| `sendProviderMessage` / `handleAppMessage` JSON IPC | Unix domain socket (`/run/ncmesh/vpnd.sock`, `0600`) with identical JSON actions plus `list_tunnels` and `--interface` targeting |

## Build

```sh
cargo build --release --locked -p ncmesh-vpn-linux
```

Produces `target/release/ncmesh-vpnd` and `target/release/ncmesh-vpnctl`.

## Single & Multiple Concurrent Interfaces

### Single interface
```sh
sudo target/release/ncmesh-vpnd \
  --interface ncmesh0 \
  --state-dir /var/lib/ncmesh/ncmesh0 \
  --socket /run/ncmesh/vpnd.sock
```

### Multiple interfaces in one daemon
```sh
sudo target/release/ncmesh-vpnd \
  --socket /run/ncmesh/vpnd.sock \
  --tunnel ncmesh0:/var/lib/ncmesh/personal:mesh \
  --tunnel ncmesh1:/var/lib/ncmesh/work:work.mesh
```

Tunnels start sequentially so `ncmesh1` probes live kernel routes after `ncmesh0` is up and
automatically shifts away from `ncmesh0`'s occupied prefixes (for example `ncmesh0` on
`fd00::/16` + `100.64.0.0/10`, `ncmesh1` on `fd6e::/16` + `198.18.0.0/15`) while translating
at the tunnel edge via RFC 1624 so peers remain interoperable.

### Controlling the daemon
```sh
sudo target/release/ncmesh-vpnctl list
sudo target/release/ncmesh-vpnctl -i ncmesh0 info
sudo target/release/ncmesh-vpnctl -i ncmesh0 share
sudo target/release/ncmesh-vpnctl -i ncmesh0 pair 'ncmesh://...'
sudo target/release/ncmesh-vpnctl -i ncmesh0 exit <peer>
sudo target/release/ncmesh-vpnctl -i ncmesh0 exit --clear
```

## RAM-Only Ephemeral Exit Server (`--exit-server --ephemeral`)

Run a stateless, RAM-only Exit Node that never writes `.crypto_seed` to persistent disk,
enables Linux IP forwarding + scoped `nftables` masquerade (`table inet ncmesh_exit`), and
cleanly deletes its rules, restores sysctls, and securely wipes its ephemeral identity on
shutdown:

```sh
sudo target/release/ncmesh-vpnd \
  --interface ncmesh0 \
  --exit-server \
  --ephemeral \
  --socket /run/ncmesh/vpnd.sock
# Optional: pin WAN egress interface explicitly via --exit-wan-iface eth0
```

- **RAM-only identity (`--ephemeral`)**: creates a `0700` per-run directory under
  `/run/ncmesh-ephemeral`, verifies `tmpfs`/`ramfs` via `statfs` (refusing persistent disk),
  generates a fresh `ncmesh` identity purely in RAM, and overwrites + unlinks `.crypto_seed`
  and removes the directory on shutdown or drop.
- **Scoped forwarding & NAT (`--exit-server`)**: saves and enables
  `/proc/sys/net/ipv4/ip_forward` and `/proc/sys/net/ipv6/conf/all/forwarding`, loads an
  isolated `table inet ncmesh_exit` (`iifname "<tun>" oifname "<wan>" masquerade`, strict
  `<tun>` ↔ `<wan>` forward accept, and drops for peer-to-peer / loopback / link-local /
  overlay ranges), and deletes `table inet ncmesh_exit` + restores prior sysctls on shutdown.
- **Per-peer authorization**: `vpn-core` enforces strict canonical `src_ip` anti-spoof and
  only forwards external egress/return traffic for explicitly authorized peers:
  ```sh
  sudo target/release/ncmesh-vpnctl info
  sudo target/release/ncmesh-vpnctl share
  sudo target/release/ncmesh-vpnctl allow-exit <peer> true
  ```

## Hardware Security Key Custody (`--hwkey` / `--yubikey`)

Protect an identity's 32-byte post-quantum `.crypto_seed` with any standard USB hardware
security key so that:
- Plaintext `.crypto_seed` is **never stored on persistent disk** (sealed in `0600` `.crypto_seed.hwkey` with AWS-LC `HMAC-SHA-384` Encrypt-then-MAC).
- At daemon start, `.crypto_seed` is unwrapped **only into a `0700` `tmpfs`/`ramfs` RAM directory** (`/run/ncmesh-ephemeral/...`) and immediately wiped from process memory.
- **Work only while attached**: `ncmesh-vpnd` continuously monitors physical USB presence of the unlocking key and immediately tears down the tunnel, routes, DNS, and RAM `.crypto_seed` if the key is unplugged.
- **Multiple enrolled keys per identity**: mix any combination of primary + backup keys across vendors and modes.

### Supported Standards & Linux Packages
- **FIDO2 CTAP2 `hmac-secret` (default, vendor-agnostic)**: works with YubiKey 5 / Security Key, Nitrokey 3 / FIDO2, SoloKey / Solo 2, Google Titan, Feitian, Token2, OnlyKey, etc. Uses `libfido2.so.1` directly at runtime via `dlopen` (preinstalled on most systemd Linux distros; falls back automatically to `fido2-tools` CLI if `libfido2.so.1` is absent).
- **HMAC-SHA1 Challenge-Response (OTP Slot 1 or 2)**: works with YubiKey and compatible OTP tokens. Requires `yubikey-personalization` (`apt install yubikey-personalization`).

### Enrolling Primary & Backup Keys
```sh
# 1. Seal an existing identity (or add --generate for a new identity) with a FIDO2 key:
sudo target/release/ncmesh-vpnctl hwkey enroll \
  --mode fido2 --label primary-nitrokey --pin --generate

# Or using YubiKey OTP Challenge-Response (Slot 2):
sudo target/release/ncmesh-vpnctl hwkey enroll \
  --mode chalresp --slot 2 --label primary-yubikey

# 2. Add a backup key (can be a different vendor or mode):
sudo target/release/ncmesh-vpnctl hwkey add \
  --mode fido2 --label backup-yubikey

# 3. Inspect enrolled slots & test unlock without starting the tunnel:
sudo target/release/ncmesh-vpnctl hwkey list
sudo target/release/ncmesh-vpnctl hwkey verify

# 4. Run ncmesh-vpnd (auto-detects .crypto_seed.hwkey, or require explicitly via --hwkey / --yubikey):
sudo target/release/ncmesh-vpnd --interface ncmesh0 --hwkey
# Unplugging the active key immediately stops the tunnel and wipes the RAM seed.

# 5. Remove a lost backup key (refuses removing the last remaining slot) or unseal back to disk:
sudo target/release/ncmesh-vpnctl hwkey remove backup-yubikey
sudo target/release/ncmesh-vpnctl hwkey unseal
```
(`ncmesh-vpnctl yubikey ...` is supported as an alias for `ncmesh-vpnctl hwkey ...`.)

## Systemd Units

- Single/multi-interface daemon: `systemd/ncmesh-vpnd.service`
- Per-interface independent instances: `systemd/ncmesh-vpnd@.service`
  ```sh
  sudo install -m 0755 target/release/ncmesh-vpnd target/release/ncmesh-vpnctl /usr/local/bin/
  sudo install -m 0644 systemd/ncmesh-vpnd.service systemd/ncmesh-vpnd@.service /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl enable --now ncmesh-vpnd
  # or per-interface instances:
  sudo systemctl enable --now ncmesh-vpnd@ncmesh0
  sudo systemctl enable --now ncmesh-vpnd@work
  ```

## OpenRC Service (Gentoo / Alpine / Non-Systemd)

- Init script: `openrc/ncmesh-vpnd` (uses `supervise-daemon`, supports symlinked multi-interface instances)
- Config defaults: `openrc/ncmesh-vpnd.confd`
  ```sh
  install -m 0755 target/release/ncmesh-vpnd target/release/ncmesh-vpnctl /usr/local/bin/
  install -m 0755 openrc/ncmesh-vpnd /etc/init.d/ncmesh-vpnd
  install -m 0644 openrc/ncmesh-vpnd.confd /etc/conf.d/ncmesh-vpnd
  rc-update add ncmesh-vpnd default
  rc-service ncmesh-vpnd start
  # optional second interface:
  ln -s ncmesh-vpnd /etc/init.d/ncmesh-vpnd.work
  rc-update add ncmesh-vpnd.work default
  rc-service ncmesh-vpnd.work start
  ```

## Verification

```sh
# Unit tests (cross-platform) + clippy
cargo test --locked -p ncmesh-vpn-linux
cargo clippy --locked -p ncmesh-vpn-linux --all-targets -- -D warnings

# Live Linux kernel TUN + Netlink + multi-interface prefix shifting + split-DNS test
# inside an unprivileged user+network namespace (no root needed on kernels allowing userns):
unshare -Urn cargo test --locked -p ncmesh-vpn-linux --test linux_kernel_tests -- --nocapture
```
