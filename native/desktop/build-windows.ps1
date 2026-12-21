# Run from an x64 Developer PowerShell. Everything downloaded is pinned
# and extracted in the build directory, including the metadata generator.
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $source
if (!$env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $source 'target' }
$env:CARGO_PROFILE_DEV_DEBUG='0'
$build = Join-Path $env:CARGO_TARGET_DIR 'native-dev'
$tools = Join-Path $build 'packages'
New-Item -ItemType Directory -Force $tools | Out-Null
function Get-SdkPayload([string]$Id,[string]$Version,[string]$Digest){
    $zip = Join-Path $tools "$Id.$Version.zip"
    if (!(Test-Path $zip)) {
        Invoke-WebRequest -Uri "https://api.nuget.org/v3-flatcontainer/$Id/$Version/$Id.$Version.nupkg" -OutFile "$zip.partial"
        Move-Item -LiteralPath "$zip.partial" -Destination $zip
    }
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $Digest) {throw "Digest mismatch for $Id"}
    $out = Join-Path $tools "$Id.$Version"
    New-Item -ItemType Directory -Force $out | Out-Null
    tar.exe -xf $zip -C $out
    if($LASTEXITCODE){ throw "Cannot extract $Id" }
    return $out
}
$winrt=Get-SdkPayload 'microsoft.windows.cppwinrt' '2.0.250303.1' '955e3051b35db1c00177ed14ab6b7b995c3b32a53fdb6c184ea53b1dba66e439'
$foundation=Get-SdkPayload 'microsoft.windowsappsdk.foundation' '1.8.260803002' 'b9232041afd605b606c6f78f442d92ead0076453f1f2a3260d2b7f8089bcab0e'
$interactive=Get-SdkPayload 'microsoft.windowsappsdk.interactiveexperiences' '1.8.260708001' '496eea92d353b5d3601b67353f06dcadd6d2d9b635575acebe6e42587dbfad76'
$winui=Get-SdkPayload 'microsoft.windowsappsdk.winui' '1.8.260803003' 'bdf72c0cbc385ba6e6ab916b17d3aa00950811c9d6372d11ac2f32f1c83f2496'
# The Microsoft.UI.Xaml metadata references these types. Only the WinMD
# is fed to cppwinrt. No WebView runtime or loader is linked or distributed.
$types=Get-SdkPayload 'microsoft.web.webview2' '1.0.3179.45' '70bd381c5d67f97a6a80294001cde125ab5b24b6d36098ad901d8e15efd752d0'
$winmd=(Get-ChildItem -Recurse -Path $types -Filter 'Microsoft.Web.WebView2.Core.winmd'|Select-Object -First 1).FullName
$metadata=Join-Path $env:WindowsSdkDir "UnionMetadata\$($env:WindowsSDKVersion.TrimEnd('\'))\Windows.winmd"
if (!(Test-Path $metadata)) {throw "No Windows SDK metadata at $metadata"}
& "$winrt\bin\cppwinrt.exe" -in "$foundation\metadata" -in "$interactive\metadata\10.0.18362.0" -in "$winui\metadata" -in $metadata -in $winmd -out "$build\generated"
if ($LASTEXITCODE) {throw 'WinRT projection failed'}
python "$PSScriptRoot\localize.py" "$build\generated" --windows
if ($LASTEXITCODE) {throw 'Native UI catalog validation failed'}
cargo build --locked --lib -p cfw-tauri-shell
if ($LASTEXITCODE) {throw 'Rust build failed'}
$env:INCLUDE="$build\generated;$foundation\include;$winui\include;$env:INCLUDE"
$env:LIB="$foundation\lib\native\x64;$env:LIB"
Copy-Item -LiteralPath "$foundation\runtimes\win-x64\native\Microsoft.WindowsAppRuntime.Bootstrap.dll" -Destination $build
Set-Location $build
Copy-Item "$PSScriptRoot\windows\desktop.manifest" .
Copy-Item "$source\apps\cfw-tauri-shell\icons\platforms\windows\icon.ico" desktop.ico -Force
rc.exe /nologo /i "$PSScriptRoot\service-icons" /fo desktop.res "$PSScriptRoot\windows\desktop.rc"
if ($LASTEXITCODE) {throw 'Version resource compilation failed'}
$flags=@('/nologo','/std:c++20','/utf-8','/EHsc','/MD','/permissive-','/bigobj','/Zc:__cplusplus','/W4','/WX','/external:anglebrackets','/external:W0','/Fpui.pch','/c')
cl.exe @flags /Ycplatform.h "$PSScriptRoot\windows\platform.cpp"
if ($LASTEXITCODE) { throw 'C++ platform headers failed' }
cl.exe @flags /Yuplatform.h "$PSScriptRoot\windows\main.cpp"
if ($LASTEXITCODE) { throw 'WinUI compilation failed' }
& "$PSScriptRoot\windows\link.cmd"
if ($LASTEXITCODE) { throw 'Native link failed' }
$imports=dumpbin.exe /dependents 'Clash for Windows.exe'
if ($LASTEXITCODE -or $imports -match 'WebView|msedge|Microsoft\.WindowsAppRuntime') { throw 'Browser or GUI dependency on the standalone finisher, or inspection failure' }
$imports

$image=Join-Path $build 'Clash for Windows.exe'
[ordered]@{
  source=(git -C $source rev-parse HEAD)
  profile='debug'
  target='x86_64-pc-windows-msvc'
  filename='Clash for Windows.exe'
  bytes=(Get-Item -LiteralPath $image).Length
  sha256=(Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
  release_accepted=$false
} | ConvertTo-Json | Set-Content (Join-Path $build 'build-receipt.json') -Encoding utf8NoBOM
