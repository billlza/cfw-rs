# The service, MSI and proxy checks run only on the disposable hosted worker.
param(
    [switch]$UpgradeFrom051,
    [ValidateSet('Full','Network','Interactions')][string]$Checks='Full'
)
if($UpgradeFrom051 -and $Checks -ne 'Full'){throw 'Upgrade always exercises the full network lifecycle'}
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:CFW_NATIVE_SERVICE_MUTATION_TESTS -cne '1'){throw 'Disposable GitHub-hosted Windows worker required'}
$root=(Resolve-Path "$PSScriptRoot/../../..").Path
Set-Location $root
$source=& "$PSScriptRoot/desktop-source.ps1"
$evidence=Join-Path $env:RUNNER_TEMP 'native-installed'
$installed=Join-Path $env:ProgramFiles 'Clash for Windows'
foreach ($location in @($installed,"$env:LOCALAPPDATA\Clash for Windows","$env:ProgramData\Clash for Windows")) {
    if(Test-Path -LiteralPath $location){throw 'A preexisting deployment must not be changed'}
}
if(@([ServiceProcess.ServiceController]::GetServices() | Where-Object ServiceName -ceq 'CFWAuthority').Count){throw 'Existing service'}
New-Item -ItemType Directory -Path $evidence | Out-Null
$engine=Join-Path $env:RUNNER_TEMP 'native-engine'
python scripts/windows_engine.py build --repository $root --output $engine
if($LASTEXITCODE){throw 'Pinned engine preparation failed'}
cargo build --locked -p cfw-windows-engine --bin cfw-windows-runtime
if($LASTEXITCODE){throw 'Runtime build failed'}
cargo build --locked -p cfw-windows-engine --features native-service-validation --example native-service-fixture
if($LASTEXITCODE){throw 'Launcher build failed'}
$launcher=(Resolve-Path -LiteralPath (Join-Path $root 'target/debug/examples/native-service-fixture.exe')).ProviderPath
$packageRoot=Join-Path $evidence 'package'
./scripts/windows/build_development_msi.ps1 -Runtime "$root/target/debug/cfw-windows-runtime.exe" -DesktopDirectory "$root/target/native-dev" -EngineDirectory "$engine/artifacts" -Source $source -Output $packageRoot
$package=Get-Content "$packageRoot/package.json" -Raw|ConvertFrom-Json
$build=Get-Content "$packageRoot/development-receipt.json" -Raw|ConvertFrom-Json
$expected=(Get-FileHash "$root/target/native-dev/Clash for Windows.exe").Hash.ToLowerInvariant()
if($build.source -cne $source -or $build.desktop_sha256 -cne $expected -or $build.package_sha256 -cne $package.package_sha256 -or $build.manifest_sha256 -cne $package.manifest_sha256){throw 'Desktop receipt mismatch'}
$msi=(Resolve-Path -LiteralPath (Join-Path $packageRoot 'CFW-development-windows-x64.msi')).ProviderPath
if ($package.source -cne $source -or $package.desktop_is_fixture -or $package.signed -or $package.release_accepted -or (Get-FileHash -LiteralPath $msi).Hash -ne $package.package_sha256){throw 'MSI verification failed'}
if ($Checks -eq 'Network') {
    # Drive the native commands and the same verified engine that went
    # into this MSI. No system proxy, TUN or installed profile is involved.
    $env:CFW_TEST_NATIVE_ROUTES = '1'
    $env:CFW_ENGINE_HOST_PATH = Join-Path $engine 'artifacts/cfw-engine-host.exe'
    $env:CFW_ENGINE_HOST_SHA256 = $build.engine_sha256
    $env:CFW_ENGINE_HOST_VERSION = (Get-Content "$packageRoot/manifest.json" -Raw | ConvertFrom-Json).engine_version
    $env:CFW_WINDOWS_EVIDENCE = Join-Path $env:RUNNER_TEMP 'cfw-windows-regression'
    $env:CFW_WINDOWS_SENDER = (Resolve-Path -LiteralPath "$env:RUNNER_TEMP/process-client.exe").Path
    $env:CFW_TEST_ROUTE_POLICY = (Get-Content -LiteralPath "$env:RUNNER_TEMP/route-policy.txt" -Raw).Trim()
    try {
        New-Item -Type Directory -Path $env:CFW_WINDOWS_EVIDENCE | Out-Null
        cargo clippy --locked -p cfw-tauri-shell --lib --tests -- -D warnings
        if ($LASTEXITCODE) {throw 'Native test lint failed'}
        cargo test --locked -p cfw-tauri-shell --lib -- commands::profiles::tests::route_cleanup:: --test-threads=1 --nocapture |
            Tee-Object -FilePath "$evidence/route-cleanup.log"
        if ($LASTEXITCODE) {throw 'Native Windows regression failed'}
        foreach ($marker in @('Verified native route cleanup and persistence',
                              'Verified native route switch matrix',
                              'Verified 6 Direct same-exit callbacks and 30 same-exit commits',
                              'Verified URLTest switched from A to B with the original flow intact',
                              'Verified 19 process policies through JSON and Clash imports',
                              'Verified 340 Windows process exits',
                              'Verified 33 credential catalog boundaries',
                              'Verified 17 credential input and binding cases',
                              'Verified 51 Windows protected-store cases',
                              'Verified 87 profile edits including 33 second-process writes')) {
            if (!(Select-String -Quiet -LiteralPath "$evidence/route-cleanup.log" -SimpleMatch $marker)) {
                throw "Missing native test result: $marker"
            }
        }
        python -I -B "$PSScriptRoot/verify_windows_matrix.py" $env:CFW_WINDOWS_EVIDENCE $source $package.package_sha256 $build.engine_sha256
        if ($LASTEXITCODE) {throw 'Incomplete Windows regression receipts'}
    } finally {
        Remove-Item Env:CFW_TEST_NATIVE_ROUTES, Env:CFW_ENGINE_HOST_PATH, Env:CFW_ENGINE_HOST_SHA256, Env:CFW_ENGINE_HOST_VERSION,
            Env:CFW_WINDOWS_EVIDENCE, Env:CFW_WINDOWS_SENDER, Env:CFW_TEST_ROUTE_POLICY
    }
}
function Invoke-DesktopMsi([ValidateSet('i','x')][string]$action){
    $log=Join-Path $evidence "$action.log"
    Write-Host "Starting MSI /$action for $((Get-Item -LiteralPath $msi).Length) verified bytes"
    $start=[Diagnostics.ProcessStartInfo]::new((Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe'))
    $start.UseShellExecute=$false
    foreach($arg in @("/$action",$msi,'/qn','/norestart','REBOOT=ReallySuppress','/l*vx',$log)){
        $start.ArgumentList.Add($arg)
    }
    $setup=[Diagnostics.Process]::Start($start)
    try{
        if(!$setup.WaitForExit(180000)){throw 'Unknown MSI transaction state'}
        if($setup.ExitCode){
            if(Test-Path -LiteralPath $log){
                # Log only installer operation names and codes, never environment or property values.
                Get-Content -LiteralPath $log | ForEach-Object {
                    if($_ -match '(Note: 1: [0-9]+|MainEngineThread is returning [0-9]+|Action ended [^: ]+:[^ ]+ [a-zA-Z0-9_.]+\. Return value [0-9]+)'){
                        $Matches[0]
                    }
                } | Select-Object -Last 15 | Write-Host
            }
            throw "MSI /$action failed: $($setup.ExitCode)"
        }
        Write-Host "Completed MSI /$action"
    }finally{$setup.Dispose()}
}
function Invoke-UiStep([string]$name) {
    $env:CFW_UI_OPERATION=$name
    $env:CFW_LABEL_FILE=Join-Path $PSScriptRoot 'expected-labels.json'
    $env:CFW_CHECK_PROCESS_ID=$launch.process_id
    $env:CFW_UI_STEP_SCRIPT="$PSScriptRoot/installed-controls.ps1"
    $command='& ([scriptblock]::Create([IO.File]::ReadAllText($env:CFW_UI_STEP_SCRIPT))) $env:CFW_CHECK_PROCESS_ID $env:CFW_UI_OPERATION $env:CFW_LABEL_FILE'
    $result=powershell.exe -NoProfile -NonInteractive -Command $command
    if($LASTEXITCODE){
        $result | Where-Object {$_ -cmatch '^INTERACTION (PASS|OBSERVED) [a-zA-Z0-9 -]+$'} | Write-Host
        throw "Installed UI action failed: $name"
    }
    return $result
}
function Write-RuntimeDiagnostics([switch]$RequirePeak) {
    # The service keeps the last fault per stage. Its private records can
    # include paths and addresses. Report only a fixed category and stage,
    # before attempting Quit or MSI removal can replace those records.
    $directory=Join-Path $env:ProgramData 'Clash for Windows\authority-v1\diagnostics'
    # Robocopy returns 1 when files were copied. Keep its exit status local
    # to this process, and never forward paths or command output to the log.
    $capture=Join-Path $evidence ('diagnostics-'+[guid]::NewGuid())
    $start=[Diagnostics.ProcessStartInfo]::new((Join-Path ([Environment]::GetFolderPath('System')) 'robocopy.exe'))
    $start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    foreach($arg in @($directory,$capture,'last-runtime-error-*.json','/B','/R:0','/W:0','/NJH','/NJS','/NP','/NFL','/NDL')){
        $start.ArgumentList.Add($arg)
    }
    $copy=[Diagnostics.Process]::Start($start)
    try{
        $stdout=$copy.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
        $stderr=$copy.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if(!$copy.WaitForExit(15000)){
            $copy.Kill()
            throw 'Service diagnostic copy timed out'
        }
        [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr))
        if($copy.ExitCode -notin 0,1){throw "Unexpected diagnostic copy result $($copy.ExitCode)"}
    }finally{$copy.Dispose()}
    $seen=0
    $peak=Join-Path $capture 'last-runtime-error-journal_peak.json'
    if(Test-Path -LiteralPath $peak){
        $timing=Get-Content -LiteralPath $peak -Raw | ConvertFrom-Json
        $line=[string]$timing.error
        if($timing.stage -cne 'journal_peak' -or $line -cnotmatch '\A[a-zA-Z]{1,32} total_us=(\d+) locks_us=\d+ recovery_us=\d+ anchor_us=(\d+) anchor_writes=(\d+) registry_writes=(\d+) journal_us=\d+ head_us=\d+\z'){throw 'Malformed journal timing record'}
        Write-Host "Authority journal peak $line"
        if($RequirePeak){
            $total=[uint64]$Matches[1]
            $committing=[uint64]$Matches[2]
            $count=[uint32]$Matches[3]
            $registryWrites=[uint32]$Matches[4]
            $service=Get-CimInstance -ClassName Win32_Service -Filter "Name='CFWAuthority'"
            if(!$service.ProcessId -or $timing.process_id -ne $service.ProcessId){throw 'Stale journal timing record'}
            if($registryWrites -ne 0){throw 'Runtime journal touched the shared registry write path'}
            if($count -lt 2 -or !$total -or $committing -gt $total){throw 'Incomplete independent anchor publication'}
            if($total -ge 5000000){throw 'Journal exhausted the five-second service deadline'}
        }
    }elseif($RequirePeak){throw 'Missing journal timing record'}
    foreach($step in 'connection','request_admission','request_deadline','request_rejection','reply','lease_ending','supervision','service') {
        $file=Join-Path $capture "last-runtime-error-$step.json"
        if(!(Test-Path -LiteralPath $file)){continue}
        $record=Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        if($record.stage -cne $step){throw 'Unexpected diagnostic record'}
        $detail=[string]$record.error
        if($step -in 'request_rejection','request_deadline' -and $detail -cmatch '^command=([A-Za-z]{1,32}) elapsed_ms=([0-9]{1,12}) journal_ms=([0-9]{1,12}) (.*)$'){
            $kindLabel=$Matches[1]
            $totalTime=$Matches[2]
            $writeTime=$Matches[3]
            $detail=$Matches[4]
            Write-Host "Rejected service command $kindLabel elapsed_ms=$totalTime journal_ms=$writeTime"
        }
        $kind=switch -Regex ($detail) {
            'deadline|timed out' {'deadline';break}
            'pipe has been ended|pipe is being closed' {'pipe closed';break}
            'process has exited' {'peer exited';break}
            'stale' {'stale revision';break}
            'recovering|quarantined' {'authority recovery';break}
            'does not own|identity' {'identity';break}
            'lease|heartbeat' {'lease';break}
            'journal|publication' {'storage';break}
            'session|console' {'session';break}
            'cleanup|restoration' {'cleanup';break}
            default {'unclassified'}
        }
        $seen++
        Write-Host "Last service diagnostic for $step = $kind"
        if($RequirePeak -and $step -ceq 'request_deadline'){throw 'Service command deadline exceeded'}
    }
    if(!$seen){Write-Host 'No recorded service errors'}
}
function Get-TunnelAddresses {
    Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ceq '198.18.64.1'
}
function Test-TunnelPath([string]$Phase){
    $addresses=@(Get-TunnelAddresses)
    if($addresses.Count -ne 1){throw 'The tunnel address is missing or ambiguous'}
    $body=Join-Path $evidence "$Phase.txt"
    # Use an unbound socket and no application proxy. Windows must pick the
    # tunnel interface for the same connectivity probe as the runtime tests.
    $route=curl.exe --noproxy '*' --ipv4 --http1.1 --silent --show-error --fail --max-time 15 --output $body --write-out '%{http_code} %{local_ip} %{remote_ip}' http://www.msftconnecttest.com/connecttest.txt
    if($LASTEXITCODE -or $route -cnotmatch '^200 198\.18\.64\.1 ([0-9.]+)$' -or
       [IO.File]::ReadAllText($body) -cne 'Microsoft Connect Test'){
        throw "System-routed tunnel response failed in $Phase"
    }
    $selected=@(Find-NetRoute -RemoteIPAddress ($route.Split(' ')[2])|Where-Object InterfaceIndex -eq $addresses[0].InterfaceIndex)
    if(!$selected.Count){throw "Windows selected an unexpected interface in $Phase"}
    Write-Host "Tunnel HTTP and source interface verified in $Phase"
    return $addresses[0].InterfaceIndex
}
# A separate, identity-checked medium-integrity process per test group.
# Dot-source to retain its verified PID and process handle for cleanup.
function Start-DesktopSession([string]$Receipts) {
    if ($worker) {$worker.Dispose()}
    $launch=$null
    $env:CFW_NATIVE_SERVICE_SOURCE=$source
    $env:CFW_NATIVE_SERVICE_RECEIPTS=$Receipts
    $start=[Diagnostics.ProcessStartInfo]::new($launcher)
    $start.UseShellExecute=$false
    $start.ArgumentList.Add('--installed-gui-validation')
    $worker=[Diagnostics.Process]::Start($start)
    $deadline=[datetime]::UtcNow.AddSeconds(45)
    while(!(Test-Path "$Receipts/resume.json")){
        if($worker.HasExited -or [datetime]::UtcNow -gt $deadline){throw 'Launcher did not resume the ordinary-user application'}
        Start-Sleep -Milliseconds 300
    }
    $launch=Get-Content "$Receipts/launch.json" -Raw|ConvertFrom-Json
    if($launch.source -cne $source -or $launch.integrity_rid -ne 8192 -or $launch.administrator_member -or $launch.desktop_is_fixture -or $launch.image_sha256 -cne $expected){throw 'Desktop launch admission failed'}
}
function Stop-DesktopSession {
    Invoke-UiStep 'quit'
    if(!$worker.WaitForExit(35000) -or $worker.ExitCode){throw 'Ordinary-user desktop exit failed'}
    $end=Get-Content "$env:CFW_NATIVE_SERVICE_RECEIPTS/exit.json" -Raw|ConvertFrom-Json
    if($end.exit_code -ne 0 -or !$end.user_proxy_unchanged -or $end.process_creation_time -ne $launch.process_creation_time){throw 'Incorrect exit or user proxy state'}
}
function Test-NetworkLifecycle {
    $port=[int](Invoke-UiStep 'start')
    if($port -lt 1 -or $port -gt 65535){throw 'Mixed port missing'}
    $http=Invoke-NativeNetworkProbe 'http' $port $launch
    Write-Host "Installed HTTP forwarding verified: $($http.http_forwarding_verified)"
    Invoke-UiStep 'stop'
    $closed=Invoke-NativeNetworkProbe 'closed' $port $launch
    Write-Host "Listener release verified: $($closed.listener_refused)"
    Invoke-UiStep 'system-on'
    $system=Invoke-NativeNetworkProbe 'system-http' $port $launch
    Write-Host "WinINet system proxy verified: $($system.wininet_via_proxy_verified)"
    Invoke-UiStep 'system-off'
    $null=Invoke-NativeNetworkProbe 'http' $port $launch 'local-after-system'
    Invoke-UiStep 'tun-on'
    $adapter=Test-TunnelPath 'tunnel'
    Invoke-UiStep 'join'
    $both=Invoke-NativeNetworkProbe 'system-http' $port $launch 'combined-proxy'
    if ($system.tunnel_route_observed -ne $false -or $both.tunnel_route_observed -ne $true -or
        !$system.wininet_origin -or $both.wininet_origin -cne $system.wininet_origin) {
        throw 'The combined probe must observe the new tunnel route and retain the pre-tunnel private origin'
    }
    Write-Host "Combined WinINet proxy verified: $($both.wininet_via_proxy_verified)"
    Write-Host 'Confirmed tunnel route selection and original private WinINet origin'
    $combinedAdapter=Test-TunnelPath 'combined'
    Invoke-UiStep 'leave'
    $null=Invoke-NativeNetworkProbe 'closed' $port $launch 'combined-closed'
    $restoredAdapter=Test-TunnelPath 'restored-tunnel'
    Invoke-UiStep 'tun-off'
    $null=Invoke-NativeNetworkProbe 'http' $port $launch 'local-after-tun'
    if(@(Get-TunnelAddresses).Count -or @(Get-NetAdapter -IncludeHidden | Where-Object {
        $_.InterfaceIndex -in @($adapter,$combinedAdapter,$restoredAdapter)
    }).Count){throw 'Tunnel interface was not released'}
    Invoke-UiStep 'stop'
    $null=Invoke-NativeNetworkProbe 'closed' $port $launch 'final-closed'
    Write-Host 'Tunnel adapter, listener and original user proxy restoration verified'
}
if(@(Get-TunnelAddresses).Count){throw 'Tunnel address already in use'}
$worker=$null
if($UpgradeFrom051){
    & "$PSScriptRoot/upgrade.ps1" -Runtime "$root/target/debug/cfw-windows-runtime.exe" -DesktopDirectory "$root/target/native-dev" -EngineDirectory "$engine/artifacts" -Evidence $evidence -Source $source -Installed $installed
}else{
    Invoke-DesktopMsi 'i'
}
try {
    $admission = & "$installed/cfw-windows-runtime.exe" --check-installation $package.manifest_sha256
    if ($LASTEXITCODE){throw 'Installation identity check failed'}
    $verified=$admission | ConvertFrom-Json
    if(!$verified.installation_verified -or $verified.release.product_code -cne $package.product_code -or $verified.release.package_code -cne $package.package_code){throw 'Installed MSI identity mismatch'}
    if((Get-FileHash "$installed/Clash for Windows.exe").Hash.ToLowerInvariant() -cne $expected){throw 'Unexpected installed executable'}
    if ((Get-Service CFWAuthority).Status -ne 'Running'){throw 'Service unavailable'}
    . Start-DesktopSession $evidence
    Import-Module "$root/scripts/windows/installed_gui_probes.psm1" -ArgumentList $launcher,$source,$evidence -Force
    Write-Host 'Confirmed ordinary-user native desktop identity'
    # Keep the immediate post-install network test and the interaction
    # suite independent on CI. Both jobs install and verify a real MSI.
    if($Checks -eq 'Interactions'){
        Invoke-UiStep 'configure'
    }else{
        Test-NetworkLifecycle
    }
    Invoke-UiStep 'preferences'
    Stop-DesktopSession
    if(!$UpgradeFrom051 -and $Checks -ne 'Network') {
        & "$PSScriptRoot/prepare-interactions.ps1" -Evidence $evidence
        $failures=@()
        foreach($case in 'options','invalid','documents','migration','local','traffic','checks','providers','personalization','tray') {
            $session=Join-Path $evidence $case
            New-Item -Path $session -ItemType Directory | Out-Null
            . Start-DesktopSession $session
            try {
                Invoke-UiStep $case
            } catch {
                $failures+=$case
                Write-Host "Interaction session failed: $case"
            }
            Stop-DesktopSession
        }
        if ($failures.Count) {throw "Failed interaction sessions: $($failures -join ', ')"}
    }
    Write-RuntimeDiagnostics -RequirePeak
} catch {
    # Keep the failed assertion and report only a fixed diagnostic category.
    # Probe stderr can contain addresses and must stay on the runner.
    foreach($logFile in Get-ChildItem -LiteralPath $evidence -Filter '*-probe-stderr.log'){
        if(!$logFile.Length){continue}
        $category=switch -Regex ([IO.File]::ReadAllText($logFile.FullName)){
            'private interface|pre-tunnel' {'private origin';break}
            'manual proxy endpoint' {'proxy settings';break}
            'WinINet|fixture response' {'WinINet forwarding';break}
            'listener' {'listener state';break}
            default {'network observation'}
        }
        Write-Host "Native probe failed ($category)"
    }
    try {Write-RuntimeDiagnostics}
    catch {Write-Warning 'Could not classify the last service diagnostics'}
    if($launch -and $worker -and !$worker.HasExited){
        try {Invoke-UiStep 'quit'}
        catch {Write-Warning 'The failed UI session could not be closed through its Quit control'}
    }
    throw
} finally {
    if($worker -and !$worker.HasExited -and !$worker.WaitForExit(190000)){throw 'Cannot safely uninstall with the session still open'}
    Invoke-DesktopMsi 'x'
    if((Test-Path $installed) -or @([ServiceProcess.ServiceController]::GetServices() | Where-Object ServiceName -ceq 'CFWAuthority').Count){throw 'Incomplete service cleanup'}
}
