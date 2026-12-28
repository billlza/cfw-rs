# Read-only. Compare WinRT to NetConnectionProfile and the corresponding
# Windows adapter, without writing SSIDs or adapter identities to the log.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Disposable Windows runner required'
}
$source = & "$PSScriptRoot/desktop-source.ps1"
$interfaces = @(Get-NetConnectionProfile | Where-Object {
    $_.IPv4Connectivity -ne 'Disconnected' -or $_.IPv6Connectivity -ne 'Disconnected'
} | ForEach-Object {
    $adapter = Get-NetAdapter -IncludeHidden -InterfaceIndex $_.InterfaceIndex -ErrorAction Stop
    ([guid]$adapter.InterfaceGuid).ToString('D')
} | Sort-Object -Unique)
if (!$interfaces.Count) { throw 'No independent connected interface for WinRT comparison' }

function Read-ProxyState {
    $key = Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $state = @{}
    foreach ($name in @('ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL')) {
        $state[$name] = $key.GetValue($name)
    }
    return ([ordered]@{
        Enabled=$state.ProxyEnable; Server=$state.ProxyServer
        Bypass=$state.ProxyOverride; Automatic=$state.AutoConfigURL
    } | ConvertTo-Json -Compress)
}

$before = Read-ProxyState
$log = Join-Path $env:RUNNER_TEMP 'network-observation.log'
$env:CFW_TEST_ADAPTERS = $interfaces -join ','
try {
    cargo test --locked -p cfw-platform --features native-shell-validation --lib -- --exact network_context::history_positions_and_partial_observations windows::network::tests::hosted_network_observation_soak --test-threads=1 --nocapture |
        Tee-Object -FilePath $log
    if ($LASTEXITCODE) { throw 'Windows network observations failed' }
    foreach ($marker in @('Verified 714 Wi-Fi history combinations', 'Verified 219 network observations')) {
        if (!(Select-String -Quiet -LiteralPath $log -SimpleMatch $marker)) { throw "Missing $marker" }
    }
    cargo test --locked -p cfw-platform --example network-context
    if ($LASTEXITCODE) { throw 'Network check tests failed' }
    cargo build --locked -p cfw-platform --example network-context
    if ($LASTEXITCODE) { throw 'Network check build failed' }
    $output = Join-Path $env:RUNNER_TEMP 'cfw-windows-network-check'
    New-Item -ItemType Directory -Path $output | Out-Null
    $image = Join-Path $output 'network-context.exe'
    Copy-Item -LiteralPath 'target/debug/examples/network-context.exe' -Destination $image
    $digest = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
    $summary = & $image --sample
    if ($LASTEXITCODE -or !($summary -cmatch '^samples=16 observations=')) { throw 'Network check sample failed' }
    if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest) {
        throw 'Network check executable changed'
    }
    $summary | Write-Host
    [ordered]@{
        source=$source; file='network-context.exe'; sha256=$digest
        target='x86_64-pc-windows-msvc'; release_accepted=$false
    } | ConvertTo-Json | Set-Content (Join-Path $output 'network-context.json') -Encoding utf8NoBOM
} finally {
    Remove-Item Env:CFW_TEST_ADAPTERS
    if ($before -cne (Read-ProxyState)) { throw 'Network observation changed proxy settings' }
}
Write-Host 'WinRT observation and unchanged user proxy verified'
