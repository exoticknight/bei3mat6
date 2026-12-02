$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') {
    throw 'Current sandbox runtime is Windows-only; other platforms fail closed.'
}
Push-Location $PSScriptRoot
try {
    $output = Join-Path $PSScriptRoot 'build/windows'
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    & go build -trimpath '-ldflags=-H=windowsgui' -o (Join-Path $output 'bei3mat6.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'Windows single EXE build failed.' }
    Write-Output 'Built build/windows/bei3mat6.exe. Use synthetic data only.'
} finally {
    Pop-Location
}
