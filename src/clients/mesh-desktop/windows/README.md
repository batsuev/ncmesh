# ncmesh Desktop for Windows (WinUI 3 + Wintun Service)

Native Windows 10/11 desktop VPN application (`NcmeshApp`, C# / WinUI 3) paired with a
privileged Rust Windows Service (`ncmesh-vpnd-win`) built on top of [`ncmesh-vpn-core`](../../shared/vpn-core/README.md).

## Architecture

| Component | Path | Responsibility |
| --- | --- | --- |
| `ncmesh-vpn-core` | `../../shared/vpn-core/` | Shared Rust L3 VPN engine, multi-identity `MultiIdentityHub`, anti-spoof, `*.mesh` Split DNS, Windows IP Helper (`GetUnicastIpAddressTable` + `GetIpForwardTable2`) host route probing, and C ABI (`ncmesh_vpn_core.dll`). |
| `ncmesh-vpn-windows` | `service/` | Privileged Windows Service (`ncmesh-vpnd-win.exe`) + CLI (`ncmesh-vpnctl-win.exe`) managing a Wintun L3 adapter, IP Helper unicast addresses & overlay/Exit-Node/bypass routes, NRPT Split DNS (`DnsPolicyConfig`), SCM power-resume events, and a DACL-protected Named Pipe (`\\.\pipe\ncmesh-vpnd` with `PIPE_REJECT_REMOTE_CLIENTS`). |
| `NcmeshCore` | `app/NcmeshCore/` | .NET 8 core library: exact C99-bool P/Invoke bridge (`NcmeshVpnNative`, `VpnFfiBridge`), async `NamedPipeIpcClient`, Windows DPAPI seed store (`DpapiSeedStore`), and observable `VpnStore`. |
| `NcmeshApp` | `app/NcmeshApp/` | Native WinUI 3 Fluent Design desktop UI (Mica backdrop, 6 navigation views: Peers & Paths, Relays, Pair & Share, Identities, Live Events, Tunnel & Security). |

## Modes

- **Windows Service (Wintun)** — Automatically attaches to `ncmesh-vpnd-win` over `\\.\pipe\ncmesh-vpnd`
  for full system-wide L3 routing (`fd00::/16` + dynamic shift, `100.64.0.0/10` CGNAT IPv4, Exit Node `/1`
  split-default with underlay bypass `/32` & `/128` loop guards, and NRPT `*.mesh` Split DNS) without
  running the GUI elevated.
- **Local Mesh (In-Process)** — Runs `ncmesh_vpn_core.dll` directly in-process for peer pairing,
  multi-identity management, relay probing, and diagnostics without requiring Administrator rights or Wintun.

## Prerequisites

- Windows 10 (build 19041+) or Windows 11 (x64 or ARM64)
- Rust 1.99+ (MSVC toolchain), CMake
- .NET 8 SDK + Windows App SDK 1.6 (installed automatically via NuGet restore)
- For kernel Wintun mode: official signed `wintun.dll` from [wintun.net](https://www.wintun.net/) placed
  beside `ncmesh-vpnd-win.exe` (matching architecture: `amd64` or `arm64`).

## Build & Test

```powershell
# 1. Build ncmesh_vpn_core.dll + ncmesh-vpnd-win.exe + ncmesh-vpnctl-win.exe
.\src\clients\mesh-desktop\windows\Scripts\build-rust.ps1 -Profile release

# 2. Run Rust unit tests
cargo test --locked -p ncmesh-vpn-core -p ncmesh-vpn-windows

# 3. Run C# NcmeshCore tests against the live ncmesh_vpn_core.dll
Copy-Item target\release\ncmesh_vpn_core.dll src\clients\mesh-desktop\windows\app\NcmeshCore.Tests\
dotnet test src\clients\mesh-desktop\windows\app\NcmeshCore.Tests\NcmeshCore.Tests.csproj -c Release

# 4. Build & stage WinUI 3 desktop bundle
.\src\clients\mesh-desktop\windows\Scripts\bundle-app.ps1 -Configuration Release -Platform x64
```

## Installing the Windows Service (Administrator PowerShell)

```powershell
# Install and start the background service (LocalSystem)
.\ncmesh-vpnd-win.exe install --adapter ncmesh0 --state-dir C:\ProgramData\ncmesh\default
sc.exe start NcmeshVpnd

# Inspect status or pair via CLI
.\ncmesh-vpnctl-win.exe tunnels
.\ncmesh-vpnctl-win.exe status

# Stop and remove the service
.\ncmesh-vpnd-win.exe uninstall
```
