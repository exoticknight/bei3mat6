$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') {
    throw 'Current sandbox runtime is Windows-only; other platforms fail closed.'
}
Push-Location $PSScriptRoot
try {
    $output = Join-Path $PSScriptRoot 'build'
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    foreach ($name in @('bei3mat6-parser', 'bei3mat6-worker')) {
        & go build -trimpath '-ldflags=-H=windowsgui' -o (Join-Path $output "$name.exe") "./cmd/$name"
        if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
    }
    $setup = Start-Process -FilePath (Join-Path $output 'bei3mat6-worker.exe') `
        -ArgumentList '--prepare-parser' -WindowStyle Hidden -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw 'Parser profile/execute permission setup failed.' }
    Write-Output 'Built key worker and no-key LPAC parser. Run build.ps1 to also build the GUI.'
} finally {
    Pop-Location
}
