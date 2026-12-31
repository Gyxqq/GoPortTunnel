$ErrorActionPreference = "Stop"

Set-Location (Split-Path -Parent $PSScriptRoot)

$Arch = if ($env:GOARCH) { $env:GOARCH } else { "amd64" }

$required = @(
    "dist/windows-$Arch/tunnel-server.exe",
    "dist/windows-$Arch/tunnel-client.exe",
    "dist/linux-$Arch/tunnel-server",
    "dist/linux-$Arch/tunnel-client"
)
$missing = $false
foreach ($path in $required) {
    if (-not (Test-Path -LiteralPath $path)) {
        $missing = $true
    }
}
if ($missing) {
    Write-Host "build artifacts missing for GOARCH=$Arch; running scripts/build.ps1" -ForegroundColor Yellow
    $env:GOARCH = $Arch
    & (Join-Path $PSScriptRoot "build.ps1")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# The packaging helper must run on the host architecture.
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
go run ./scripts/releasepack -arch $Arch
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
