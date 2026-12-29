# Run on a Windows 11 host with the Windows Sandbox CLI. All DNS mutations
# happen inside a new sandbox with no external network or clipboard access.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$manifest = Join-Path $repo 'Cargo.toml'
$wsb = (Get-Command wsb.exe -CommandType Application).Source
$runner = (Get-Command cargo-nextest.exe -CommandType Application).Source

$id = [guid]::NewGuid().ToString()
$work = Join-Path $repo "target\osdns-windows-$id"
$inputDir = Join-Path $work 'bin'
$outputDir = Join-Path $work 'results'
$started = $false
New-Item -ItemType Directory -Path $work | Out-Null
try {
    New-Item -ItemType Directory -Path $inputDir, $outputDir | Out-Null
    $archive = Join-Path $inputDir 'dns.tar.zst'
    cargo nextest archive --manifest-path $manifest --locked --all-features --archive-file $archive `
        --test windows --test backend_matrix --test dns_lab
    if ($LASTEXITCODE -ne 0) { throw 'Could not archive the Windows tests' }
    Copy-Item -LiteralPath $runner, $manifest, (Join-Path $repo '.config/nextest.toml') -Destination $inputDir
    Copy-Item -LiteralPath (Join-Path $repo '.github\scripts\windows-integration.ps1') -Destination $inputDir
    # A fresh sandbox may lack the Visual C++ runtime used by the MSVC target.
    Copy-Item -LiteralPath (Join-Path $env:windir 'System32\vcruntime140.dll') -Destination $inputDir

    # Read-only mappings represent their contents at share time.
    $guest = @'
$ErrorActionPreference = 'Stop'
$log = 'C:\osdns-results\windows.log'
try {
    if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or (Get-NetAdapter)) {
        throw 'Expected a Windows Sandbox with no network adapter'
    }
    # Nextest extracts the test executables to a private temporary path.
    # Make the staged VC runtime visible to those executables as well.
    $env:Path = "C:\osdns-tests;$env:Path"
    $env:OSDNS_LAB_BACKEND = 'disposable-windows'
    $env:OSDNS_ALLOW_SYSTEM_MUTATION = '1'
    & C:\osdns-tests\windows-integration.ps1 -ArchiveDirectory C:\osdns-tests -ResolverLab *>&1 |
        Out-File -Encoding utf8 -FilePath $log
    # PnP removal can finish before the adapter provider releases its
    # registry key. Require a successful, empty enumeration after removal.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try {
            if (!(Get-NetAdapter -ErrorAction Stop)) { break }
        } catch {
            if ($_.FullyQualifiedErrorId -ne 'Windows System Error 1018,Get-NetAdapter') { throw }
        }
        if ($timer.Elapsed.TotalSeconds -ge 10) { throw 'Could not verify removal of the lab adapter' }
        Start-Sleep -Milliseconds 100
    }
    $rules = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
    $journal = "$env:ProgramData\osdns\journal"
    if (((Test-Path -LiteralPath $rules) -and (Get-ChildItem -LiteralPath $rules)) -or
        ((Test-Path -LiteralPath $journal) -and (Get-ChildItem -LiteralPath $journal -Filter '*.json'))) {
        throw 'The lab left an NRPT rule or journal behind'
    }
    'Cleanup verified' | Add-Content -LiteralPath $log -Encoding utf8
} catch {
    $_ | Out-String | Add-Content -LiteralPath $log -Encoding utf8
    $_.ScriptStackTrace | Add-Content -LiteralPath $log -Encoding utf8
    exit 1
}
'@
    Set-Content -LiteralPath (Join-Path $inputDir 'run.ps1') -Value $guest -Encoding utf8
    $binaries = [Security.SecurityElement]::Escape($inputDir)
    $results = [Security.SecurityElement]::Escape($outputDir)
    $config = "<Configuration><Networking>Disable</Networking><VGpu>Disable</VGpu><ClipboardRedirection>Disable</ClipboardRedirection><AudioInput>Disable</AudioInput><MappedFolders><MappedFolder><HostFolder>$binaries</HostFolder><SandboxFolder>C:\osdns-tests</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder><MappedFolder><HostFolder>$results</HostFolder><SandboxFolder>C:\osdns-results</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder></MappedFolders></Configuration>"
    $sandbox = & $wsb start --id $id --config $config --raw | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $sandbox.Id -ne $id) { throw "Could not create Windows Sandbox $id" }
    $started = $true
    $command = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\osdns-tests\run.ps1'
    $result = & $wsb exec --id $id --run-as System --command $command --raw | ConvertFrom-Json
    $log = Join-Path $outputDir 'windows.log'
    if (!(Test-Path -LiteralPath $log)) { throw "Windows Sandbox returned no log (exit $($result.ExitCode))" }
    $lines = Get-Content -LiteralPath $log -Encoding utf8
    $lines
    if ($LASTEXITCODE -ne 0 -or $result.ExitCode -ne 0 -or $lines[-1] -ne 'Cleanup verified') {
        throw "Windows resolver lab failed. See $log"
    }
} finally {
    if ($started) {
        & $wsb stop --id $id --raw
        if ($LASTEXITCODE -ne 0) { throw "Cannot close test sandbox $id" }
    }
    # Delete only the private staging files. Keep the isolated guest's log.
    if (Test-Path -LiteralPath $inputDir) {
        Get-ChildItem -LiteralPath $inputDir -File | Remove-Item -Force
        Remove-Item -LiteralPath $inputDir
    }
}
