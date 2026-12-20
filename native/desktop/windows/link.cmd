@echo off
link.exe /nologo /out:"Clash for Windows.exe" /subsystem:windows /incremental:no /opt:ref /opt:icf main.obj platform.obj "%CARGO_TARGET_DIR%\debug\cfw_desktop.lib" Microsoft.WindowsAppRuntime.Bootstrap.lib WindowsApp.lib runtimeobject.lib ole32.lib shell32.lib user32.lib advapi32.lib userenv.lib bcrypt.lib kernel32.lib ntdll.lib ws2_32.lib crypt32.lib ncrypt.lib secur32.lib dbghelp.lib iphlpapi.lib gdi32.lib shlwapi.lib oleaut32.lib uuid.lib powrprof.lib setupapi.lib cfgmgr32.lib wlanapi.lib wintrust.lib version.lib propsys.lib netapi32.lib rpcrt4.lib
exit /b %errorlevel%
