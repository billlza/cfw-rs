# Run from the installed desktop lane on an empty, disposable Windows worker.
# Qualification packages carry the real WinUI and service. Only these copies
# contain the WiX failure actions. The final upgrade uses the ordinary MSI.
[CmdletBinding()]
param([string]$Runtime,[string]$DesktopDirectory,[string]$EngineDirectory,
      [string]$Evidence,[string]$Source,[string]$Installed)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (!$IsWindows -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:CFW_NATIVE_SERVICE_MUTATION_TESTS -cne '1' -or $Source -cne (& "$PSScriptRoot/desktop-source.ps1") -or
    $Installed -cne (Join-Path $env:ProgramFiles 'Clash for Windows') -or (Test-Path $Installed)) {
    throw 'Expected a clean upgrade runner'
}
Import-Module "$PSScriptRoot/../../../scripts/fixtures/windows_runtime_msi.psm1" -Force
function Read-Package([string]$Directory, [string]$Commit, [string]$Version) {
    $entry=Get-Content -LiteralPath "$Directory/package.json" -Raw|ConvertFrom-Json
    $receipt=Get-Content -LiteralPath "$Directory/development-receipt.json" -Raw|ConvertFrom-Json
    $entry.path=(Resolve-Path -LiteralPath "$Directory/CFW-development-windows-x64.msi").ProviderPath
    if($entry.source -cne $Commit -or $receipt.source -cne $Commit -or $entry.desktop_is_fixture -or
       $entry.signed -or $entry.release_accepted -or $receipt.production_build_allocated -or
       $entry.msi_version -cne $Version -or $entry.package_sha256 -cne $receipt.package_sha256 -or
       $entry.manifest_sha256 -cne $receipt.manifest_sha256 -or
       (Get-FileHash -LiteralPath $entry.path).Hash.ToLowerInvariant() -cne $entry.package_sha256 -or
       (Get-FileHash -LiteralPath "$Directory/manifest.json").Hash.ToLowerInvariant() -cne $entry.manifest_sha256 -or
       (Get-RuntimeMsiProductState $entry.product_code) -ne -1){ throw "Invalid or already installed $Version package" }
    return $entry
}
function Assert-Installed($Expected) {
    $path=Join-Path $Installed 'cfw-windows-runtime.exe'
    $checker=& $path --check-installation $Expected.manifest_sha256
    if($LASTEXITCODE){throw 'Installed image admission failed'}
    $check=$checker|ConvertFrom-Json
    $svc=Get-CimInstance Win32_Service -Filter "Name='CFWAuthority'"
    if(!$check.installation_verified -or $check.release.product_code -cne $Expected.product_code -or
        $check.release.package_code -cne $Expected.package_code -or $check.release.version -cne $Expected.msi_version -or
        $check.release.build -ne $Expected.build_number -or $svc.State -cne 'Running' -or
        $svc.StartMode -cne 'Auto' -or $svc.ProcessId -le 0 -or
        (Get-Process -Id $svc.ProcessId).Path -ine $path){throw 'Wrong desktop registration or service identity'}
    $manifest=Get-Content "$Installed/runtime-installation-v2.json" -Raw|ConvertFrom-Json
    $hashes=@{'Clash for Windows.exe'=$manifest.desktop_sha256;'cfw-windows-runtime.exe'=$manifest.runtime_sha256;
        'cfw-engine-host.exe'=$manifest.engine_sha256;'runtime-installation-v2.json'=$Expected.manifest_sha256;
        'EngineThirdPartyNotices.zip'=$Expected.engine_notices_sha256;'wintun.dll'=$Expected.wintun_sha256}
    $bootstrap='Microsoft.WindowsAppRuntime.Bootstrap.dll'
    if ($Expected.msi_version -ceq '0.5.1') {
        if (Test-Path "$Installed/$bootstrap"){throw 'The 0.6.0 bootstrap library survived rollback'}
    } else {
        $hashes[$bootstrap]='280275d5c4d509e85e394ff99bfb271fb0d6426718b1fa0913dce5888f847d14'
    }
    foreach($image in $hashes.Keys){
        if((Get-FileHash -LiteralPath "$Installed/$image").Hash.ToLowerInvariant() -cne $hashes[$image]) {
            throw "Installed file identity differs for $image"
        }
    }
    Write-Host "Verified $($Expected.msi_version) installation, $($hashes.Count) payloads and running authority"
}
& "$PSScriptRoot/previous-msi.ps1" -EngineDirectory $EngineDirectory -Candidate $Source -NewPackage "$Evidence/package"
$old=Read-Package (Join-Path $env:RUNNER_TEMP 'cfw-previous/package') '7a3ba4f18eaa50a1e8601b042a7b6b151ca9e375' '0.5.1'
$new=Read-Package "$Evidence/package" $Source '0.6.0'
if ($new.build_number -le $old.build_number){throw 'Development update build must advance'}
$packages=@{}
foreach($test in 'failed-maintenance','failed-commit') {
    $candidate=Join-Path $Evidence "$test-msi"
    ./scripts/windows/build_development_msi.ps1 -Runtime $Runtime -DesktopDirectory $DesktopDirectory -EngineDirectory $EngineDirectory -Source $Source -Output $candidate -UpgradeRollbackProbe
    $packages[$test]=Read-Package $candidate $Source '0.6.0'
}
$null=Invoke-RuntimeMsi -Fixture $old -Operation install -Evidence $Evidence -DesktopUpgrade
Assert-Installed $old
foreach($test in 'failed-maintenance','failed-commit'){
    $params=@{Fixture=$packages[$test];Operation=$test;Evidence=$Evidence;DesktopUpgrade=$true;
        ExpectedProductCode=$old.product_code;ExpectedPackageCode=$old.package_code;ExpectedMsiVersion=$old.msi_version}
    $result=Invoke-RuntimeMsi @params
    if(!$result.completed -or $result.exit_code -ne 1603){throw "Expected transaction rollback for $test"}
    Assert-Installed $old
    Write-Host "Rollback verified after $test"
}
$null=Invoke-RuntimeMsi -Fixture $new -Operation upgrade -Evidence $Evidence -PreviousProductCode $old.product_code -DesktopUpgrade
Assert-Installed $new
Write-Host 'Verified 0.5.1 to 0.6.0 major upgrade with the unmodified development MSI'
# Windows Installer must refuse a downgrade without removing the newer app.
$log=Join-Path $Evidence 'downgrade.log'
$start=[Diagnostics.ProcessStartInfo]::new((Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe'))
$start.UseShellExecute=$false
foreach($arg in '/i',$old.path,'/qn','/norestart','REBOOT=ReallySuppress','/l*vx',$log){$start.ArgumentList.Add($arg)}
$client=[Diagnostics.Process]::Start($start)
try {
    if(!$client.WaitForExit(180000)){throw 'Unknown downgrade transaction state'}
    if($client.ExitCode -ne 1603 -or !(Select-String -LiteralPath $log -SimpleMatch 'A newer Clash for Windows version is installed.' -Quiet) -or
        (Get-RuntimeMsiProductState $old.product_code) -ne -1){throw 'Expected downgrade rejection'}
} finally { $client.Dispose() }
Assert-Installed $new
Write-Host 'Verified downgrade rejection without modifying the new installation'
