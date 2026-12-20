# The service, MSI and proxy checks run only on the disposable hosted worker.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:CFW_NATIVE_SERVICE_MUTATION_TESTS -cne '1'){throw 'Disposable GitHub-hosted Windows worker required'}
$root=(Resolve-Path "$PSScriptRoot/../../..").Path
Set-Location $root
$source=git rev-parse HEAD
if($source -cne $env:GITHUB_SHA){throw 'Checkout differs from event'}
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
    if($LASTEXITCODE){throw "Installed UI action failed: $name"}
    return $result
}
$worker=$null
Invoke-DesktopMsi 'i'
try {
    $admission = & "$installed/cfw-windows-runtime.exe" --check-installation $package.manifest_sha256
    if ($LASTEXITCODE){throw 'Installation identity check failed'}
    $verified=$admission | ConvertFrom-Json
    if(!$verified.installation_verified -or $verified.release.product_code -cne $package.product_code -or $verified.release.package_code -cne $package.package_code){throw 'Installed MSI identity mismatch'}
    if((Get-FileHash "$installed/Clash for Windows.exe").Hash.ToLowerInvariant() -cne $expected){throw 'Unexpected installed executable'}
    if ((Get-Service CFWAuthority).Status -ne 'Running'){throw 'Service unavailable'}
    $env:CFW_NATIVE_SERVICE_SOURCE=$source
    $env:CFW_NATIVE_SERVICE_RECEIPTS=$evidence
    $start=[Diagnostics.ProcessStartInfo]::new($launcher)
    $start.UseShellExecute=$false
    $start.ArgumentList.Add('--installed-gui-validation')
    $worker=[Diagnostics.Process]::Start($start)
    $deadline=[datetime]::UtcNow.AddSeconds(45)
    while(!(Test-Path "$evidence/resume.json")){
        if($worker.HasExited -or [datetime]::UtcNow -gt $deadline){throw 'Launcher did not resume the ordinary-user application'}
        Start-Sleep -Milliseconds 300
    }
    $launch=Get-Content "$evidence/launch.json" -Raw|ConvertFrom-Json
    if($launch.source -cne $source -or $launch.integrity_rid -ne 8192 -or $launch.administrator_member -or $launch.desktop_is_fixture -or $launch.image_sha256 -cne $expected){throw 'Desktop launch admission failed'}
    Import-Module "$root/scripts/windows/installed_gui_probes.psm1" -ArgumentList $launcher,$source,$evidence -Force
    Write-Host 'Confirmed ordinary-user native desktop identity'
    $port=[int](Invoke-UiStep 'start')
    if($port -lt 1 -or $port -gt 65535){throw 'Mixed port missing'}
    $http=Invoke-NativeNetworkProbe 'http' $port $launch
    Write-Host "Installed HTTP forwarding verified: $($http.http_forwarding_verified)"
    Invoke-UiStep 'stop'
    $closed=Invoke-NativeNetworkProbe 'closed' $port $launch
    Write-Host "Listener release verified: $($closed.listener_refused)"
    Invoke-UiStep 'quit'
    if(!$worker.WaitForExit(35000) -or $worker.ExitCode){throw 'Ordinary-user desktop exit failed'}
    $end=Get-Content "$evidence/exit.json" -Raw|ConvertFrom-Json
    if($end.exit_code -ne 0 -or !$end.user_proxy_unchanged -or $end.process_creation_time -ne $launch.process_creation_time){throw 'Incorrect exit or user proxy state'}
} finally {
    if($worker -and !$worker.HasExited -and !$worker.WaitForExit(190000)){throw 'Cannot safely uninstall with the session still open'}
    Invoke-DesktopMsi 'x'
    if((Test-Path $installed) -or @([ServiceProcess.ServiceController]::GetServices() | Where-Object ServiceName -ceq 'CFWAuthority').Count){throw 'Incomplete service cleanup'}
}
