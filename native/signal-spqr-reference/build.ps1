# Build the isolated Signal SPQR reference adapter on Windows.
# The upstream SPQR build script compiles its protobuf schema with protoc.
$ErrorActionPreference = 'Stop'
$version = '37.0'
$expectedSha256 = '52c6d9c7e3172f1b4fdd4fe4701f6f743acd95a0cb8cbc8d780cf540ce98ec54'
$toolsDir = Join-Path $PSScriptRoot '.tools'
$protocRoot = Join-Path $toolsDir "protoc-$version"
$protoc = Join-Path $protocRoot 'bin\protoc.exe'
if (-not (Test-Path $protoc)) {
    New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null
    $archive = Join-Path $toolsDir "protoc-$version-win64.zip"
    $url = "https://github.com/protocolbuffers/protobuf/releases/download/v$version/protoc-$version-win64.zip"
    Invoke-WebRequest -Uri $url -OutFile $archive
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expectedSha256) {
        Remove-Item -LiteralPath $archive -Force
        throw "protoc archive SHA-256 mismatch. Expected $expectedSha256, got $actual"
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $protocRoot -Force
}
if (-not (Test-Path $protoc)) { throw "protoc.exe was not found after extraction." }
$env:PROTOC = $protoc
$env:PATH = "C:\msys64\mingw64\bin;" + $env:PATH
Set-Location $PSScriptRoot
cargo +stable-x86_64-pc-windows-gnu test --release --locked
if ($LASTEXITCODE -ne 0) { throw "SPQR reference tests failed." }
cargo +stable-x86_64-pc-windows-gnu build --release --locked
if ($LASTEXITCODE -ne 0) { throw "SPQR reference release build failed." }
$binary = Join-Path $PSScriptRoot 'target\release\qorvex-signal-spqr-reference.exe'
if (-not (Test-Path $binary)) { throw "Expected executable was not produced: $binary" }
Write-Output "SPQR_REFERENCE_BINARY=$binary"
Write-Output "SPQR_REFERENCE_SHA256=$((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash)"

