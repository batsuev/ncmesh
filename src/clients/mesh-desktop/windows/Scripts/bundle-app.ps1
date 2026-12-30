param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [ValidateSet("x64", "ARM64")]
    [string]$Platform = "x64",
    [string]$WintunDllPath = ""
)

$ErrorActionPreference = "Stop"

$WinRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..\..")).Path
$RustProfile = $Configuration.ToLowerInvariant()
$Rid = "win-$($Platform.ToLowerInvariant())"

& (Join-Path $PSScriptRoot "build-rust.ps1") -Profile $RustProfile
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$AppProj = Join-Path $WinRoot "app\NcmeshApp\NcmeshApp.csproj"
$BundleDir = Join-Path $WinRoot "build\ncmesh-windows-$Rid"

Write-Host "==> Publishing WinUI 3 NcmeshApp ($Configuration / $Rid) to $BundleDir"
& dotnet publish $AppProj -c $Configuration -p:Platform=$Platform -r $Rid --self-contained false -o $BundleDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$RustOut = Join-Path $RepoRoot "target\$RustProfile"
Copy-Item (Join-Path $RustOut "ncmesh_vpn_core.dll") $BundleDir -Force
Copy-Item (Join-Path $RustOut "ncmesh-vpnd-win.exe") $BundleDir -Force
Copy-Item (Join-Path $RustOut "ncmesh-vpnctl-win.exe") $BundleDir -Force

if (-not [string]::IsNullOrWhiteSpace($WintunDllPath) -and (Test-Path $WintunDllPath)) {
    Copy-Item $WintunDllPath (Join-Path $BundleDir "wintun.dll") -Force
}

Write-Host "==> Staged Windows desktop bundle at: $BundleDir"
