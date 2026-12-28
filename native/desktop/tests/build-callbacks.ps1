# Run immediately after build-windows.ps1 in the same Developer PowerShell.
# Only the desktop validation lane builds this console test. The MSI and
# the application entry point always use the original desktop objects.
$ErrorActionPreference = 'Stop'
$build = Join-Path $env:CARGO_TARGET_DIR 'native-dev'
Push-Location -LiteralPath $build
try {
    $flags = @('/nologo','/std:c++20','/utf-8','/EHsc','/MD','/permissive-','/bigobj','/Zc:__cplusplus',
               '/W4','/WX','/external:anglebrackets','/external:W0','/c')
    cl.exe @flags "$PSScriptRoot\winui_callbacks.cpp"
    if ($LASTEXITCODE) { throw 'WinUI callback test compilation failed' }
    $libs = @('WindowsApp','runtimeobject','ole32','shell32','user32','advapi32','userenv','bcrypt',
              'kernel32','ntdll','ws2_32','crypt32','ncrypt','secur32','dbghelp','iphlpapi','gdi32',
              'shlwapi','shcore','oleaut32','uuid','powrprof','setupapi','cfgmgr32','wlanapi','wintrust',
              'version','propsys','netapi32','rpcrt4') | ForEach-Object { "$_.lib" }
    link.exe /nologo /out:winui_callbacks.exe /subsystem:console /manifest:embed /manifestinput:desktop.manifest `
        desktop.res /incremental:no /opt:ref /opt:icf winui_callbacks.obj "$env:CARGO_TARGET_DIR\debug\cfw_desktop.lib" @libs
    if ($LASTEXITCODE) { throw 'WinUI callback test link failed' }
} finally {
    Pop-Location
}
