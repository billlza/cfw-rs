# Component compatibility drill. The original engine from the tag failed
# its vulnerability gate. Keep the verified engine, notices and driver
# identical in both MSIs. Neither development MSI is a release artifact.
[CmdletBinding()]
param([string]$EngineDirectory,[string]$Candidate,[string]$NewPackage)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$previous=Join-Path $env:RUNNER_TEMP 'cfw-previous'
$expected='7a3ba4f18eaa50a1e8601b042a7b6b151ca9e375'
$repo=Join-Path $previous 'source'
$desktop=Join-Path $previous 'desktop/Clash for Windows.exe'
$runtime=Join-Path $repo 'target/debug/cfw-windows-runtime.exe'
$out=Join-Path $previous 'package'
$old=Get-Content "$previous/desktop/build-receipt.json" -Raw|ConvertFrom-Json
$engine=Get-Content "$EngineDirectory/build-receipt.json" -Raw|ConvertFrom-Json
$new=Get-Content "$NewPackage/development-receipt.json" -Raw|ConvertFrom-Json
$info=[Diagnostics.FileVersionInfo]::GetVersionInfo($desktop)
if (!$IsWindows -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $Candidate -cne (& "$PSScriptRoot/desktop-source.ps1") -or
    $Candidate -cne $engine.product_source -or $Candidate -cne $new.source -or
    $engine.engine_version.TrimStart('v') -cne '1.14.4' -or $new.engine_sha256 -cne $engine.host_artifact.sha256 -or
    $new.engine_notices_sha256 -cne $engine.source_notices.archive.sha256 -or
    $new.wintun_sha256 -cne $engine.wintun_artifact.sha256 -or
    $old.source -cne $expected -or $old.target -cne 'x86_64-pc-windows-msvc' -or
    $old.profile -cne 'debug' -or $old.filename -cne 'Clash for Windows.exe' -or
    $info.ProductVersion -cne '0.5.1' -or $info.ProductName -cne 'Clash for Windows' -or
    (Get-FileHash -LiteralPath $desktop).Hash.ToLowerInvariant() -cne $old.sha256) {
    throw '0.5.1 baseline source or shared engine identity mismatch'
}
New-Item -Type Directory $out|Out-Null
$manifest=[ordered]@{
    schema_version=2; product_version='0.5.1'; build_number=1
    msi_product_code=[guid]::NewGuid().ToString('B').ToUpperInvariant()
    msi_package_code='{00000000-0000-0000-0000-000000000000}'
    architecture='x86_64'; engine_version=$engine.engine_version.TrimStart('v')
    runtime_sha256=(Get-FileHash -LiteralPath $runtime).Hash.ToLowerInvariant()
    desktop_sha256=$old.sha256; engine_sha256=$new.engine_sha256
}
if($manifest.runtime_sha256 -ceq $new.runtime_sha256 -or $manifest.desktop_sha256 -ceq $new.desktop_sha256){
    throw 'Upgrade must replace both installed executables'
}
$manifest|ConvertTo-Json|Set-Content "$out/manifest.json" -Encoding utf8NoBOM
Push-Location $repo
try {
    Import-Module "$repo/scripts/windows/runtime_msi.psm1" -Force -Scope Local
    $inputs=@{
        Runtime=$runtime;Desktop=$desktop;Engine="$EngineDirectory/cfw-engine-host.exe";Wintun="$EngineDirectory/wintun.dll"
        Manifest="$out/manifest.json";ProductCode=$manifest.msi_product_code;Source=$expected;Evidence=$out
        EngineNotices="$EngineDirectory/engine-third-party-notices.zip";EngineNoticesSha256=$new.engine_notices_sha256
    }
    $package=New-WindowsRuntimeMsi @inputs
    [ordered]@{
        source=$expected;engine_source=$Candidate;engine_sha256=$manifest.engine_sha256
        desktop_sha256=$manifest.desktop_sha256;runtime_sha256=$manifest.runtime_sha256
        package_sha256=$package.package_sha256;manifest_sha256=$package.manifest_sha256
        production_build_allocated=$false;release_accepted=$false;shared_engine=$true
    }|ConvertTo-Json|Set-Content "$out/development-receipt.json" -Encoding utf8NoBOM
    Write-Host "Test-only baseline desktop/service/MSI $expected, shared engine $Candidate SHA256=$($manifest.engine_sha256)"
} finally {Pop-Location}
