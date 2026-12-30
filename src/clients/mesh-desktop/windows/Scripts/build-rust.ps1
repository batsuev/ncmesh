param(
    [ValidateSet("debug", "release")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..\..")).Path
Push-Location $RepoRoot
try {
    $CargoFlags = @("--locked")
    if ($Profile -eq "release") {
        $CargoFlags += "--release"
    }

    Write-Host "==> Building ncmesh_vpn_core.dll ($Profile) via cargo rustc --crate-type cdylib"
    & cargo rustc @CargoFlags -p ncmesh-vpn-core --lib --crate-type cdylib
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> Building Windows VPN service & CLI (ncmesh-vpnd-win.exe, ncmesh-vpnctl-win.exe)"
    & cargo build @CargoFlags -p ncmesh-vpn-windows
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $OutDir = Join-Path $RepoRoot "target\$Profile"
    Write-Host "Built:"
    Write-Host "  $(Join-Path $OutDir 'ncmesh_vpn_core.dll')"
    Write-Host "  $(Join-Path $OutDir 'ncmesh-vpnd-win.exe')"
    Write-Host "  $(Join-Path $OutDir 'ncmesh-vpnctl-win.exe')"
}
finally {
    Pop-Location
}
