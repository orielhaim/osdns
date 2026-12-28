# Run on a Windows 11 host with the Windows Sandbox CLI. All DNS mutations
# happen inside a new sandbox with no external network or clipboard access.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$manifest = Join-Path $repo 'Cargo.toml'
$wsb = (Get-Command wsb.exe -CommandType Application).Source
$artifacts = cargo test --manifest-path $manifest --locked --all-features --no-run --message-format=json --test windows --test backend_matrix --test dns_lab
if ($LASTEXITCODE -ne 0) { throw 'Could not build the Windows test binaries' }

$id = [guid]::NewGuid().ToString()
$work = Join-Path $repo "target\osdns-windows-$id"
$inputDir = Join-Path $work 'bin'
$outputDir = Join-Path $work 'results'
$started = $false
New-Item -ItemType Directory -Path $work | Out-Null
try {
    New-Item -ItemType Directory -Path $inputDir, $outputDir | Out-Null
    foreach ($line in $artifacts) {
        $item = $line | ConvertFrom-Json
        if ($item.executable -and $item.target.kind -contains 'test') {
            Copy-Item -LiteralPath $item.executable -Destination (Join-Path $inputDir "$($item.target.name).exe")
        }
    }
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
    $env:OSDNS_LAB_BACKEND = 'disposable-windows'
    $env:OSDNS_ALLOW_SYSTEM_MUTATION = '1'
    & C:\osdns-tests\windows-integration.ps1 -TestBinaryDirectory C:\osdns-tests -ResolverLab *>&1 |
        Out-File -Encoding utf8 -FilePath $log
    $rules = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
    if ((Get-NetAdapter) -or (Get-ChildItem -LiteralPath $rules -ErrorAction SilentlyContinue) -or
        (Get-ChildItem -LiteralPath "$env:ProgramData\osdns\journal" -Filter '*.json' -ErrorAction SilentlyContinue)) {
        throw 'The lab left an adapter, NRPT rule or journal behind'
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
