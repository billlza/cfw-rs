# Only this isolated baseline build compiles the historical UI. The new host
# and its installer do not use the previous frontend or its dependencies.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (!$IsWindows -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_ACTIONS -cne 'true') {
    throw 'A fresh hosted Windows runner is required'
}
$expected='7a3ba4f18eaa50a1e8601b042a7b6b151ca9e375'
$previous=Join-Path $env:RUNNER_TEMP 'cfw-previous'
$repository=Join-Path $previous 'source'
$desktop=Join-Path $previous 'desktop'
$engine=Join-Path $previous 'engine'
$package=Join-Path $previous 'package'
New-Item -Type Directory $previous,$desktop | Out-Null
git -c core.longpaths=true clone --depth 1 --branch v0.5.1-build.51006 --single-branch https://github.com/billlza/cfw-rs.git $repository
if ($LASTEXITCODE){throw 'Cannot fetch the 0.5.1 reference'}
Push-Location $repository
try {
    if ((git rev-parse HEAD) -cne $expected -or $LASTEXITCODE){throw '0.5.1 tag identity mismatch'}
    $pins=Get-Content scripts/dependency_pins.env -Raw
    function Get-BaselinePin([string]$Key) {
        $entries=[regex]::Matches($pins,"(?m)^$Key=([^\r\n]+)\r?$")
        if ($entries.Count -ne 1){throw "Ambiguous baseline pin $Key"}
        $entries[0].Groups[1].Value
    }
    # Preserve all checks performed by the pinned engine builder, including
    # current vulnerability data. Never re-label new bytes as a previous build.
    python scripts/windows_engine.py build --repository $repository --output $engine
    if ($LASTEXITCODE){throw 'The 0.5.1 engine did not pass its build gates'}
    $version=Get-BaselinePin 'NPM_VERSION'
    $archive=Join-Path $previous 'npm.tgz'
    Invoke-WebRequest "https://registry.npmjs.org/npm/-/npm-$version.tgz" -OutFile $archive
    if ((Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne (Get-BaselinePin 'NPM_ARCHIVE_SHA256')){throw 'Baseline npm digest mismatch'}
    $npm=Join-Path $previous 'npm'
    New-Item -Type Directory $npm|Out-Null
    tar.exe -xzf $archive -C $npm
    if ($LASTEXITCODE){throw 'Baseline npm extraction failed'}
    $cli=Join-Path $npm 'package/bin/npm-cli.js'
    if ((node $cli --version) -cne $version -or $LASTEXITCODE){throw 'Baseline npm version mismatch'}
    Push-Location apps/cfw-tauri-shell
    try {
        node $cli ci --ignore-scripts=false --install-links=true
        if ($LASTEXITCODE){throw 'Baseline dependency installation failed'}
    } finally {Pop-Location}
    ./scripts/build_ui_windows.ps1
    cargo build --locked -p cfw-tauri-shell --bin clash-for-mac
    if ($LASTEXITCODE){throw 'Previous desktop compilation failed'}
    cargo build --locked -p cfw-windows-engine --bin cfw-windows-runtime
    if ($LASTEXITCODE){throw 'Previous service compilation failed'}
    $binary=Join-Path $desktop 'Clash for Windows.exe'
    Copy-Item 'target/debug/clash-for-mac.exe' $binary
    [ordered]@{
        source=$expected;target='x86_64-pc-windows-msvc';profile='debug';filename='Clash for Windows.exe'
        bytes=(Get-Item $binary).Length;sha256=(Get-FileHash $binary -Algorithm SHA256).Hash.ToLowerInvariant()
        native_gui_exercised=$false;installed_runtime_exercised=$false;release_accepted=$false
    } | ConvertTo-Json | Set-Content (Join-Path $desktop 'build-receipt.json') -Encoding utf8NoBOM
    ./scripts/windows/build_development_msi.ps1 -Runtime "$repository/target/debug/cfw-windows-runtime.exe" -DesktopDirectory $desktop -EngineDirectory "$engine/artifacts" -Source $expected -Output $package
    Write-Host "Built 0.5.1 from $expected with its own source-pinned engine"
} finally {Pop-Location}
