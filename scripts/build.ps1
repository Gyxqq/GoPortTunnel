$ErrorActionPreference = "Stop"

# Run from the repository root so build output paths are stable.
Set-Location (Split-Path -Parent $PSScriptRoot)

$TargetArch = if ($env:GOARCH) { $env:GOARCH } else { "amd64" }

# Run tests and vet on the host architecture.
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
go test ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$env:CGO_ENABLED = "0"
foreach ($targetOs in @("windows", "linux")) {
    $ext = if ($targetOs -eq "windows") { ".exe" } else { "" }
    $out = "dist/$targetOs-$TargetArch"
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    $env:GOOS = $targetOs
    $env:GOARCH = $TargetArch
    foreach ($role in @("server", "client")) {
        $dest = "$out/tunnel-$role$ext"
        go build -trimpath -o $dest "./cmd/$role"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

Write-Output "built artifacts:"
Get-ChildItem -File -Recurse dist | Sort-Object FullName | ForEach-Object { $_.FullName }
