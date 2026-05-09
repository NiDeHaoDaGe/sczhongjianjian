# Cross-compile static binaries for VPS / desktop deployment.
# Output goes to ./dist/.
$ErrorActionPreference = 'Stop'

Set-Location (Join-Path $PSScriptRoot '..')

$Version = $env:VERSION
if (-not $Version) {
    try { $Version = (git describe --tags --always --dirty) 2>$null } catch { $Version = 'dev' }
}
if (-not $Version) { $Version = 'dev' }

$LdFlags = "-s -w -X main.Version=$Version"

if (-not (Test-Path dist)) { New-Item -ItemType Directory dist | Out-Null }
Get-ChildItem dist -Filter 'middleware-*' -ErrorAction SilentlyContinue | Remove-Item -Force

function Build([string]$goos, [string]$goarch, [string]$ext = '') {
    $out = "dist/middleware-$goos-$goarch$ext"
    Write-Host "==> $out"
    $env:CGO_ENABLED = '0'
    $env:GOOS = $goos
    $env:GOARCH = $goarch
    & go build -trimpath -ldflags $LdFlags -o $out ./cmd/server
    if ($LASTEXITCODE -ne 0) { throw "build failed: $goos/$goarch" }
}

Build linux   amd64
Build linux   arm64
Build darwin  amd64
Build darwin  arm64
Build windows amd64 '.exe'

Write-Host ''
Write-Host "Built: $Version"
Get-ChildItem dist/middleware-* | Format-Table Name, @{N='Size';E={"{0:N1} MB" -f ($_.Length/1MB)}}
