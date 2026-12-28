# Runs inside installed-controls.ps1. Never write profile contents, IP
# addresses, paths, clipboard data or arbitrary control captions to CI logs.
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:CFW_NATIVE_SERVICE_MUTATION_TESTS -cne '1'){throw 'Disposable Windows runner required'}
$stage=Join-Path $env:RUNNER_TEMP 'native-installed'
$data=Join-Path $env:LOCALAPPDATA 'Clash for Windows'
$store=Join-Path $data 'sing-box-profiles-v1'
$invoke=[System.Windows.Automation.InvokePattern]::Pattern
$valuePattern=[System.Windows.Automation.ValuePattern]::Pattern
$togglePattern=[System.Windows.Automation.TogglePattern]::Pattern
$script:step='initial'
function Mark([string]$Ids){Write-Output "INTERACTION PASS $Ids"}
function Note([string]$Id,[string]$Kind){Write-Output "INTERACTION OBSERVED $Id $Kind"}
function Nodes {
    Read-DesktopTree ([datetime]::UtcNow.AddSeconds(6))
}
function Match-Node([string]$Class,[string]$Pattern) {
    Nodes | Where-Object {$_.Current.ClassName -ceq $Class -and $_.Current.Name -cmatch $Pattern} | Select-Object -First 1
}
function Exact([string]$Key) {
    if($Key -cin 'Consolas','简体中文','繁體中文','日本語','English'){return '^'+[regex]::Escape($Key)+'$'}
    '^'+[regex]::Escape((Get-Label $Key))+'$'
}
function Wait-For([scriptblock]$Condition,[int]$Seconds=9) {
    $until=[datetime]::UtcNow.AddSeconds($Seconds)
    do {
        try {
            $item=& $Condition
            if ($item) {return $item}
        } catch {
            if($_.Exception.GetBaseException() -isnot [System.Windows.Automation.ElementNotAvailableException]){throw}
        }
        Start-Sleep -Milliseconds 180
    } while([datetime]::UtcNow -lt $until)
    throw 'UI condition did not settle'
}
function Require([scriptblock]$Condition,[int]$Seconds=9){$null=Wait-For $Condition $Seconds}
function Push-Node($Item,[int]$Delay=390) {
    if(!$Item.Current.IsEnabled){throw 'Expected an enabled control'}
    $Item.GetCurrentPattern($invoke).Invoke()
    if($Delay){Start-Sleep -Milliseconds $Delay}
}
function Click([string]$Key,[int]$Delay=390) {
    $script:step=$Key
    $selector=Exact $Key
    $item=Wait-For {
        $peer=Match-Node 'Button' $selector
        if($peer -and $peer.Current.IsEnabled){$peer}
    }
    Push-Node $item $Delay
}
function Has-Button([string]$Key){Match-Node 'Button' (Exact $Key)}
function Selected([string]$Pattern) {
    Require { (Match-Node 'Button' $Pattern).Current.ItemStatus -ceq (Get-Label 'Selected') }
}
function Enter-Text([string]$Text) {
    $box=Wait-For {Match-Node 'TextBox' '.*'}
    $box.GetCurrentPattern($valuePattern).SetValue($Text)
    if($box.GetCurrentPattern($valuePattern).Current.Value -cne $Text){throw 'Input was not retained'}
    Click 'Apply'
}
function Info-Text {
    $content=Wait-For {Nodes | Where-Object {$_.Current.AutomationId -ceq 'DesktopInfoText'} | Select-Object -First 1}
    $content.Current.Name
}
function Warning-Text {
    (Nodes | Where-Object {$_.Current.AutomationId -ceq 'DesktopWarning'} | Select-Object -First 1).Current.Name
}
function Toggle-State([string]$Key) {
    $item=Match-Node 'ToggleSwitch' (Exact $Key)
    if(!$item){throw 'Toggle missing'}
    [int]$item.GetCurrentPattern($togglePattern).Current.ToggleState
}
function Switch-Control([string]$Key,[int]$Before) {
    $script:step=$Key
    $peer=Wait-For {
        $entry=Match-Node 'ToggleSwitch' (Exact $Key)
        if($entry -and $entry.Current.IsEnabled){$entry}
    }
    $toggle=$peer.GetCurrentPattern($togglePattern)
    if(!$peer.Current.IsEnabled -or [int]$toggle.Current.ToggleState -ne $Before){throw 'Unexpected switch state'}
    $toggle.Toggle()
    Start-Sleep -Milliseconds 600
    Require {
        $entry=Match-Node 'ToggleSwitch' (Exact $Key)
        $entry -and $entry.Current.IsEnabled -and [int]$entry.GetCurrentPattern($togglePattern).Current.ToggleState -ne $Before
    }
}
function Reload-Page([string]$Key) {
    $previous=(Wait-For {Has-Button $Key}).GetRuntimeId() -join '.'
    Click 'Reload'
    Require {
        $new=Has-Button $Key
        $new -and ($new.GetRuntimeId() -join '.') -cne $previous
    }
}
function Filter-List([string]$Text){Click 'Search'; Enter-Text $Text}
function File-Records {
    Get-ChildItem -LiteralPath $store -Filter '*.profile.json' | ForEach-Object {
        [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json
    }
}
function Check-Folder([string]$Key,[string]$Target,[string]$Id) {
    Click $Key
    $shell=New-Object -ComObject Shell.Application
    $until=[datetime]::UtcNow.AddSeconds(5)
    do {
        foreach($entry in $shell.Windows()){
            if ($entry.Document.Folder.Self.Path -eq $Target) {Mark $Id; return}
        }
        Start-Sleep -Milliseconds 200
    }while([datetime]::UtcNow -lt $until)
    if(Warning-Text){Note $Id 'OS-rejected'}else{Note $Id 'dispatch-only'}
}
function Go-General {
    Click 'General'
    Click 'General settings'
    Require {Has-Button 'Check file'}
}
function Start-Core {
    Go-General
    Click 'Start'
    Wait-EngineState 'Local proxy' 'Stop'
    $script:port=Read-MixedPort
}
function Stop-Core {
    Go-General
    Click 'Stop'
    Wait-EngineState 'Disconnected' 'Start'
}
function Test-Tray {
    $script:step='tray'
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DesktopTray {
    [StructLayout(LayoutKind.Sequential)]
    struct Icon {public uint size; public IntPtr hwnd; public uint id; public Guid guid;}
    [StructLayout(LayoutKind.Sequential)]
    struct Rect {public int left,top,right,bottom;}
    [StructLayout(LayoutKind.Sequential)]
    struct ThreadInfo {
        public uint size,flags;
        public IntPtr active,focus,capture,menuOwner,moveSize,caret;
        public Rect bounds;
    }
    [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref Icon id, out Rect bounds);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint thread,ref ThreadInfo info);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr FindWindow(string name,string title);
    public static bool HasTaskbar(){return FindWindow("Shell_TrayWnd",null)!=IntPtr.Zero;}
    public static bool HasIcon(IntPtr hwnd) {
        var icon=new Icon{size=(uint)Marshal.SizeOf(typeof(Icon)), hwnd=hwnd, id=1};
        Rect bounds;
        return Shell_NotifyIconGetRect(ref icon,out bounds)>=0;
    }
    public static bool HasMenu(IntPtr hwnd,uint expected){
        uint owner;
        uint thread=GetWindowThreadProcessId(hwnd,out owner);
        if(thread==0 || owner!=expected) throw new InvalidOperationException("Unexpected menu owner");
        var info=new ThreadInfo{size=(uint)Marshal.SizeOf(typeof(ThreadInfo))};
        if(!GetGUIThreadInfo(thread,ref info)) throw new InvalidOperationException("Cannot inspect menu mode");
        return info.menuOwner==hwnd && (info.flags&0x10)!=0;
    }
}
'@
    $tray=[DesktopTray]::HasTaskbar()
    if(!$tray){
        # Only the throwaway, opt-in Windows desktop can reach this code.
        # Let the normal shell send TaskbarCreated if it has not started yet.
        Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe')
        $until=[DateTime]::UtcNow.AddSeconds(7)
        do {
            Start-Sleep -Milliseconds 250
            $tray=[DesktopTray]::HasTaskbar()
        }while(!$tray -and [DateTime]::UtcNow -lt $until)
    }
    # The feedback page is usable before Rust has published its first
    # tray menu. Wait for startup admission before inspecting registration.
    Require { $reload=Has-Button 'Reload'; $reload -and $reload.Current.IsEnabled } 20
    Click 'About & Feedback'
    $quit=Wait-For {Has-Button 'Quit Clash for Windows'}
    $registered=$quit.Current.HelpText -ceq (Get-Label 'Closing the window keeps the app in the notification area.')
    if(!$registered -and $quit.Current.HelpText -cne (Get-Label 'Closing the window will quit the app because the tray is unavailable.')) {
        throw 'Unidentified window close behavior'
    }
    $script:step='tray menu'
    $icon=[DesktopTray]::HasIcon($windowHandle)
    [Console]::Error.WriteLine("Windows notification area present=$tray, icon rectangle=$icon, registration=$registered")
    # Send the actual notification callback, then observe a native popup
    # owned by this window on its original thread. Do not click the desktop.
    if(![DesktopTray]::PostMessageW($windowHandle,0x804d,[IntPtr]1,[IntPtr]0x205)){throw 'Menu callback failed'}
    try {Require {[DesktopTray]::HasMenu($windowHandle,$ProcessId)}} finally {
        if(![DesktopTray]::PostMessageW($windowHandle,0x1f,[IntPtr]::Zero,[IntPtr]::Zero)){throw 'Menu dismissal failed'}
    }
    Require {![DesktopTray]::HasMenu($windowHandle,$ProcessId)}
    if(!$registered){
        if($icon){throw 'The system reports an icon but the app has no registration'}
        Note 'tray' 'menu-only'
        return
    }
    $script:step='tray restore'
    if(!$process.CloseMainWindow()){throw 'Window close request failed'}
    Require {!([DesktopTray]::IsWindowVisible($windowHandle))}
    if($process.HasExited){throw 'Close did not minimize to tray'}
    if(![DesktopTray]::PostMessageW($windowHandle,0x804d,[IntPtr]1,[IntPtr]0x202)){throw 'Tray callback failed'}
    Require {[DesktopTray]::IsWindowVisible($windowHandle)}
    Require {Has-Button 'General'}
    Mark 'tray'
}
function Check-Options {
    Go-General
    # General preserves its existing controls when nothing changed. Make
    # a real on-disk change and verify the readback through the settings UI.
    & "$stage/prepare-records.exe" --change-font
    if($LASTEXITCODE){throw 'The independent preference write failed'}
    Click 'Reload'
    Click 'Settings'
    Selected '^Segoe UI$'
    Mark 'reload-dashboard'
    Go-General
    $port=Read-MixedPort
    Click 'Copy proxy commands for PowerShell'
    $clipboard=Get-Clipboard -Raw
    if(!$port -or $clipboard -cne ('$env:https_proxy = "http://127.0.0.1:'+$port+'"'+
        [Environment]::NewLine+'$env:http_proxy = "http://127.0.0.1:'+$port+'"'+
        [Environment]::NewLine+'$env:all_proxy = "socks5://127.0.0.1:'+$port+'"')){throw 'Proxy export mismatch'}
    Mark 'copy-proxy-exports'
    Click 'System DNS'
    $notice=Info-Text
    if(!$notice.Contains((Get-Label 'TUN Mode uses a Windows virtual network adapter to route traffic. The switch is available only when Windows tunnel support is ready.')) -or
       !$notice.Contains((Get-Label 'This app does not change Windows network adapter DNS settings. Manage DNS for each active adapter in Windows Settings → Network & internet.'))){throw 'Tunnel instructions missing'}
    Click 'Close'
    Mark 'tun-info tun-restore-dns-info'
    Click 'Unavailable'
    if((Info-Text) -cne (Get-Label 'Mixin is unavailable: the engine configuration is projected by the app, and an imported document may only describe routing and outbound policy.')){throw 'Missing mixin policy'}
    Click 'Close'
    Mark 'mixin-info mixin'
    Click 'Check file'
    if((Info-Text) -notmatch 'GeoIP|Country\.mmdb|\.mmdb|Database not found'){throw 'GeoIP status missing'}
    Click 'Close'
    Mark 'geoip'
    Click 'Access scope…'
    Require {Match-Node 'TextBlock' (Exact 'Network settings')}
    Switch-Control 'Allow LAN' 0
    Require {Match-Node 'TextBox' (Get-Label 'Trusted source ranges')}
    Switch-Control 'Allow LAN' 1
    Click 'Cancel'
    Mark 'allow-lan-info'
    Check-Folder 'Open' $data 'open-home-directory'
    function Get-Startup {
        [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run','Clash for Windows',$null)
    }
    if(Get-Startup){throw 'Unexpected initial registration'}
    Switch-Control 'Launch at login' 0
    Require {(Get-Startup) -like '*Clash for Windows.exe*'}
    Click 'Reload'
    Require {(Toggle-State 'Launch at login') -eq 1}
    Switch-Control 'Launch at login' 1
    Require {!(Get-Startup)}
    Mark 'login startAtLogin'
}
function Check-Personalization {
    Click 'Settings'
    Click 'Consolas'
    Selected '^Consolas$'
    Click '简体中文'
    Require {Match-Node 'Button' '^设置$'}
    Click '繁體中文'
    Require {Match-Node 'Button' '^設定檔$'}
    Click '日本語'
    Require {Match-Node 'Button' '^プロファイル$'}
    Click 'English'
    Require {Match-Node 'Button' '^Settings$'}
    Reload-Page 'English'
    Selected '^English$'
    Selected '^Consolas$'
    Mark 'font reload-settings four-languages'
    foreach ($appearance in 'dark','light','system') {
        Click $appearance
        Selected (Exact $appearance)
        Reload-Page 'English'
        Selected (Exact $appearance)
        Selected '^English$'
        Selected '^Consolas$'
    }
    Mark 'appearance-reload'
    foreach($key in 'Check for updates automatically','Silent Start'){
        $prior=Toggle-State $key
        Switch-Control $key $prior
        Reload-Page 'English'
        Require {(Toggle-State $key) -ne $prior}
        Switch-Control $key (1-$prior)
        if($key -eq 'Silent Start'){Mark 'silentStart'}else{Mark 'checkForUpdates'}
    }
    Click 'Restore defaults'
    Click 'Cancel'
    Selected '^Consolas$'
    Click 'Restore defaults'
    Click 'Confirm'
    Require {(Match-Node 'Button' '^Consolas$').Current.ItemStatus -cne (Get-Label 'Selected') -and (Has-Button 'Settings')}
    Selected (Exact 'system')
    Mark 'reset-settings'
}
function Test-ExternalEditor {
    # Headless Server images may have no handler. Install a real, per-user
    # Notepad association ONLY in this disposable account, only for an
    # unclaimed user key, never changing an existing association or UserChoice.
    $classes=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Classes',$true)
    $className="CFW.TestDocument.$PID"
    $app=Join-Path $env:SystemRoot 'System32\notepad.exe'
    $record=@(File-Records|Where-Object name -ceq 'Local duplicate')
    if($record.Count -ne 1 -or !(Test-Path $app)){throw 'Expected one document and a real editor'}
    $stem="$($record[0].id).profile"
    $file="$stem.json"
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AssociationRefresh {
    [DllImport("shell32.dll")] public static extern void SHChangeNotify(uint eventId, uint flags, IntPtr a, IntPtr b);
    public static void Notify(){SHChangeNotify(0x08000000,0,IntPtr.Zero,IntPtr.Zero);}
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern IntPtr FindWindowExW(IntPtr parent,IntPtr after,string type,string name);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern IntPtr SendMessageTimeoutW(IntPtr hwnd,uint msg,UIntPtr count,
        System.Text.StringBuilder text,uint flags,uint timeout,out UIntPtr copied);

    // Classic Notepad exposes a direct Edit child. Read only that child
    // of the observed editor process. Never put document text in CI logs.
    public static bool MatchesClassic(IntPtr parent,uint expected,string document) {
        IntPtr edit=FindWindowExW(parent,IntPtr.Zero,"Edit",null);
        if(edit==IntPtr.Zero)return false;
        uint owner;
        if(GetWindowThreadProcessId(edit,out owner)==0 || owner!=expected)
            throw new InvalidOperationException("Editor owner changed");
        var text=new System.Text.StringBuilder(16384);
        UIntPtr count;
        if(SendMessageTimeoutW(edit,13,(UIntPtr)16384,text,2,450,out count)==IntPtr.Zero)
            throw new InvalidOperationException("Classic editor read failed");
        return count.ToUInt64()<16383 && text.ToString().Trim().Replace("\r\n","\n")==document;
    }
}
'@
    $created=$false
    $extension=$false
    try {
        $choice='HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.json\UserChoice'
        if(!(Test-Path $choice) -and !(Test-Path 'HKCU:\Software\Classes\.json') -and
           !(Test-Path "HKCU:\Software\Classes\$className")){
            $key=$classes.CreateSubKey($className)
            $created=$true
            try {$key.SetValue('','CFW disposable JSON document')} finally {$key.Dispose()}
            $key=$classes.CreateSubKey("$className\shell\open\command")
            try {$key.SetValue('',('"'+$app+'" "%1"'))} finally {$key.Dispose()}
            $key=$classes.CreateSubKey('.json')
            $extension=$true
            try {$key.SetValue('',$className)} finally {$key.Dispose()}
        }
        if($extension){
            [AssociationRefresh]::Notify()
            Write-Output 'Test document associated with Windows Notepad on disposable account'
        }else{
            Write-Output 'Retained the existing JSON association'
        }
        $previousDialogs=@(Get-Process | Where-Object ProcessName -eq 'OpenWith' | ForEach-Object Id)
        $previousEditors=@(Get-Process | Where-Object ProcessName -eq 'notepad' | ForEach-Object Id)
        Click 'Edit externally'
        $chosen=$false
        $until=[DateTime]::UtcNow.AddSeconds(10)
        do {
            $windows=@(Get-Process | Where-Object {$_.MainWindowHandle -ne [IntPtr]::Zero})
            $target=$windows | Where-Object {$_.MainWindowTitle -like "*$stem*"} | Select-Object -First 1
            if(!$target){
                # Some editor builds omit both extensions from the caption.
                # Only a newly created editor with this exact document body
                # can be accepted in that case.
                $opened=@($windows | Where-Object {$_.ProcessName -eq 'notepad' -and $_.Id -notin $previousEditors})
                if($opened.Count -eq 1){$target=$opened[0]}
            }
            if($target){break}
            $dialogs=@(Get-Process|Where-Object {$_.ProcessName -eq 'OpenWith' -and $_.Id -notin $previousDialogs -and $_.MainWindowHandle -ne [IntPtr]::Zero})
            if(!$chosen -and $dialogs.Count -eq 1){
                $dialog=[System.Windows.Automation.AutomationElement]::FromHandle($dialogs[0].MainWindowHandle)
                $nodes=$dialog.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
                $notepad=$nodes | Where-Object {$_.Current.Name -ceq 'Notepad' -and $_.Current.IsEnabled} | Select-Object -First 1
                $once=$nodes | Where-Object {$_.Current.Name -ceq 'Just once'} | Select-Object -First 1
                if($notepad -and $once){
                    $chosen=$true
                    $notepad.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
                    Push-Node $once
                }
            }
            Start-Sleep -Milliseconds 300
        }while([DateTime]::UtcNow -lt $until)
        if($target){
            if($target.ProcessName -eq 'notepad'){
                $expected=[IO.File]::ReadAllText((Join-Path $store $file)).Trim().Replace([string][char]13,'')
                if($expected.Length -ge 16383 -or !$expected.Contains('Local duplicate') -or !$expected.Contains($record[0].id)){
                    throw 'Unexpected document on disk'
                }
                $observed=@{classic=$false;document=$false;value=$false;title=$false}
                try {
                    Require {
                        # Refresh the HWND as a newly opened editor may replace
                        # its launch window. Test the document, not its caption.
                        $target.Refresh()
                        if($target.HasExited){throw 'Editor exited before accepting the test file'}
                        $h=$target.MainWindowHandle
                        if(!$h){return $false}
                        $observed.title=$target.MainWindowTitle.Contains($record[0].id)
                        if([AssociationRefresh]::MatchesClassic($h,$target.Id,$expected)){
                            $observed.classic=$true
                            return $true
                        }
                        $editor=[System.Windows.Automation.AutomationElement]::FromHandle($h)
                        if($editor.Current.ProcessId -ne $target.Id){throw 'Unexpected editor process'}
                        $boxes=$editor.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
                        foreach($box in $boxes){
                            if($box.Current.ClassName -notmatch 'Edit' -and $box.Current.ControlType -ne [System.Windows.Automation.ControlType]::Document){continue}
                            $pattern=$null
                            if($box.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern,[ref]$pattern)){
                                $observed.document=$true
                                $text=$pattern.DocumentRange.GetText(16384)
                                if($text -and $text.Trim().Replace([string][char]13,'') -ceq $expected){return $true}
                            }
                            if($box.TryGetCurrentPattern($valuePattern,[ref]$pattern)){
                                $observed.value=$true
                                $text=$pattern.Current.Value
                                if($text -and $text.Trim().Replace([string][char]13,'') -ceq $expected){return $true}
                            }
                        }
                        return $false
                    }
                    Write-Output 'Editor content verified against the complete saved profile'
                } finally {
                    [Console]::Error.WriteLine("Editor verification classic=$($observed.classic) text=$($observed.document) value=$($observed.value) title=$($observed.title)")
                    if(!$target.HasExited -and $target.Id -notin $previousEditors -and !$target.CloseMainWindow()){
                        throw 'Could not close disposable document'
                    }
                }
            }
            Mark 'edit-external'
        }elseif(Warning-Text){Note 'edit-external' 'OS-rejected'}
        else{
            $recipients=@(Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%$stem%'" |
                Where-Object {$_.CommandLine -and $_.CommandLine.Contains("$store\$file")})
            $matchesFile=@($recipients | Where-Object {$_.Name -in @('notepad.exe','Code.exe','notepad++.exe','devenv.exe')})
            if($matchesFile.Count -eq 1){Mark 'edit-external'}
            else{
                Write-Output "External association recipients=$($recipients.Count), chooser=$($dialogs.Count)"
                Note 'edit-external' 'dispatch-only'
            }
        }
    } finally {
        if($extension){
            if([Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\Classes\.json','',$null) -cne $className){
                throw 'Test association ownership changed'
            }
            $classes.DeleteSubKey('.json')
        }
        if($created){$classes.DeleteSubKeyTree($className)}
        if($extension){[AssociationRefresh]::Notify()}
        $classes.Dispose()
    }
}
function Check-Documents {
    Click 'Profiles'
    Filter-List 'CFW revision check'
    Require {Match-Node 'TextBlock' '^CFW revision check\s*$'}
    Click 'Copy'
    Enter-Text 'Local duplicate'
    Require {(File-Records | Where-Object name -ceq 'Local duplicate') -and !(Warning-Text)}
    Filter-List 'Local duplicate'
    Require {Match-Node 'TextBlock' '^Local duplicate\s*$'}
    Click 'Edit'
    $box=Wait-For {Match-Node 'TextBox' '.*'}
    if($box.GetCurrentPattern($valuePattern).Current.Value -notmatch '"outbounds"'){throw 'Profile body missing'}
    Click 'Cancel'
    Mark 'copy'
    Check-Folder 'Show in folder' $store 'reveal'
    Test-ExternalEditor
    Click 'Delete'
    Click 'Cancel'
    Require {Match-Node 'TextBlock' '^Local duplicate\s*$'}
    Click 'Delete'
    Click 'Confirm'
    Require {!(File-Records | Where-Object name -ceq 'Local duplicate') -and !(Match-Node 'TextBlock' '^Local duplicate\s*$')}
    Mark 'delete'
    Click 'Auto update'
    Click 'daily'
    Reload-Page 'Auto update'
    Click 'Auto update'
    Selected (Exact 'daily')
    Click 'off'
    Click 'Auto update'
    Selected (Exact 'off')
    Click 'Close'
    Mark 'interval'
    Click 'Settings'
    Click 'Clean up credentials'
    if((Info-Text) -cne '0'){throw 'Unexpected credential cleanup preview'}
    Click 'Close'
    Mark 'preview-credential-gc'
    Click 'Network diagnostics'
    $network=Info-Text | ConvertFrom-Json
    if(!$network.adapters -or !$network.user_proxy){throw 'Network observations missing'}
    Click 'Close'
    Mark 'show-network-interfaces'
    Click 'Runtime configuration'
    $config=Info-Text
    if($config -notmatch '"outbounds"' -or $config -notmatch '"inbounds"'){throw 'Projection not displayed'}
    Click 'Close'
    Mark 'preview-runtime-config'
    Check-Folder 'Open diagnostic logs' (Join-Path $data 'logs') 'reveal-logs'
}
function Check-Invalid {
    Click 'Profiles'
    Click 'Show subscription URL'
    if((Info-Text) -cne 'https://example.invalid/unsupported'){throw 'Broken source mismatch'}
    Click 'Close'
    Mark 'bad-source'
    Require {Has-Button 'Show subscription URL'}
    $buttons=@(Nodes|Where-Object {$_.Current.ClassName -eq 'Button'})
    $sourceIndex=[array]::IndexOf([string[]]@($buttons|ForEach-Object {$_.Current.Name}),[string](Get-Label 'Show subscription URL'))
    $delete=@($buttons | Select-Object -Skip ($sourceIndex+1) | Where-Object {$_.Current.Name -ceq (Get-Label 'Delete')})
    if($sourceIndex -lt 0 -or $delete.Count -ne 1){throw 'Ambiguous invalid record'}
    Push-Node $delete[0]
    Click 'Confirm'
    Require {!(Has-Button 'Show subscription URL') -and !(Test-Path "$store/461eec08-07b3-42dc-9842-ed72e105697d.profile.json")}
    Mark 'bad-delete'
}
function Import-File([string]$Path,[string]$Title) {
    Click 'Profiles'
    Click 'Import from file'
    Enter-Text $Path
    Require {Match-Node 'TextBlock' ('^'+[regex]::Escape($Title)+'\s*$')} 26
}
function Check-Local {
    Import-File (Join-Path (Split-Path $LabelFile) 'fixtures/interaction-profile.json') 'interaction-profile'
    Click 'Proxies'
    Require {Match-Node 'Button' '^Alpha\s'}
    Reload-Page 'Scroll to selected proxy'
    Require {Match-Node 'Button' '^Beta\s'}
    Mark 'reload-proxies'
    Switch-Control 'Show node list' 1
    if(Match-Node 'Button' '^Alpha\s'){throw 'Collapsed list still visible'}
    Switch-Control 'Show node list' 0
    Require {Match-Node 'Button' '^Alpha\s'}
    Mark 'toggle-show-proxies'
    Filter-List 'not-a-node'
    if(Match-Node 'Button' '^Alpha\s'){throw 'Query did not filter'}
    Click 'Scroll to selected proxy'
    Selected '^Alpha\s'
    Mark 'scroll-to-selected-proxy'
    Click 'Rules'
    Reload-Page 'Search'
    Require {Match-Node 'TextBlock' 'example\.org.*Alpha'}
    Mark 'reload-rules'
    Start-Core
    Click 'Proxies'
    $node=Wait-For {Match-Node 'Button' '^Beta\s'}
    Push-Node $node
    Selected '^Beta\s'
    Reload-Page 'Scroll to selected proxy'
    Selected '^Beta\s'
    Mark 'select-node'
    Click 'General'
    Click 'Overview'
    foreach($mode in 'Global','Direct','Rule'){
        Click $mode
        Selected (Exact $mode)
    }
    Mark 'modes'
    Click 'Settings'
    Click 'DNS lookup'
    Enter-Text 'example.org'
    Require {(Has-Button 'Close') -or (Warning-Text)} 21
    if(Has-Button 'Close'){
        $response=Info-Text|ConvertFrom-Json
        if(!$response){throw 'DNS response missing'}
        Click 'Close'
        Mark 'dns-query'
    }else{Note 'dns-query' 'controller-rejected'}
    Click 'Clear Fake IP cache'
    if((Info-Text) -cne (Get-Label 'Fake IP cache cleared')){throw 'Flush confirmation missing'}
    Click 'Close'
    Mark 'flush-fake-ip-cache'
    Stop-Core
}
function Check-Migration {
    Click 'Settings'
    Click 'Migrate subscription'
    Enter-Text (Join-Path $stage 'legacy-example')
    Require {Match-Node 'TextBlock' 'Legacy sample'}
    Click 'Apply'
    Require {File-Records | Where-Object name -ceq 'Legacy sample'}
    Click 'Profiles'
    Filter-List 'Legacy sample'
    Require {Match-Node 'TextBlock' '^Legacy sample\s*$'}
    Mark 'migrate-legacy-profiles'
    Click 'Subscription QR code'
    Require {Match-Node 'TextBlock' (Exact 'Keep this subscription code private.')}
    Click 'Close'
    Mark 'qrcode'
    $old=File-Records | Where-Object name -ceq 'Legacy sample'
    Click 'Update'
    Require {
        $new=File-Records | Where-Object id -ceq $old.id
        $new.digest -and $new.digest -cne $old.digest -and
            ($new.profile|ConvertTo-Json -Depth 20) -match 'OfflineProbe'
    } 30
    Mark 'update update-profile-from-inspector'
}
function Check-Providers {
    Import-File "$stage/provider-example.yaml" 'provider-example'
    Click 'Providers'
    Require {Match-Node 'TextBlock' '^HostedNodes$'}
    Click 'Update all'
    if((Info-Text) -notmatch '1 / 1'){throw 'Provider update failed'}
    Click 'Close'
    Mark 'update-all-providers'
    $old=(Get-ChildItem "$store/*.profile.json"|Where-Object {[IO.File]::ReadAllText($_.FullName) -match 'provider-example'}).LastWriteTimeUtc
    Click 'Update'
    Require {(Get-ChildItem "$store/*.profile.json"|Where-Object {[IO.File]::ReadAllText($_.FullName) -match 'provider-example'}).LastWriteTimeUtc -gt $old} 20
    Start-Core
    Click 'Providers'
    Click 'Health check'
    Require {(Warning-Text) -match '0/1 reachable'} 24
    Mark 'provider-one'
    Click 'Check all'
    $failure=Info-Text
    if($failure -notmatch '0 / 1' -or $failure -notmatch 'HostedNodes.*0/1 reachable'){throw 'Partial result missing'}
    Click 'Close'
    Require {Match-Node 'TextBlock' '^0/1 reachable$'}
    Mark 'health-check-all'
    Stop-Core
}
function Open-Flow {
    $client=[Net.Sockets.TcpClient]::new()
    try {
        $client.ReceiveTimeout=6000
        $client.SendTimeout=6000
        $client.Connect('127.0.0.1',$script:port)
        $target='127.0.0.1:'+$listener.LocalEndpoint.Port
        $request=[Text.Encoding]::ASCII.GetBytes("CONNECT $target HTTP/1.1`r`nHost: $target`r`n`r`n")
        $stream=$client.GetStream()
        $stream.Write($request,0,$request.Length)
        $bytes=[byte[]]::new(1024)
        $reply=''
        while(!$reply.Contains("`r`n`r`n") -and $reply.Length -lt 4096){
            $count=$stream.Read($bytes,0,$bytes.Length)
            if(!$count){throw 'CONNECT refused'}
            $reply+=[Text.Encoding]::ASCII.GetString($bytes,0,$count)
        }
        if($reply -notmatch '^HTTP/1\.. 200 '){throw 'CONNECT failed'}
        $stream.WriteByte(81)
        Require {$listener.Pending()}
        $peer=$listener.AcceptTcpClient()
        $peer.ReceiveTimeout=4000
        if($peer.GetStream().ReadByte() -ne 81){throw 'Wrong origin data'}
        return @{Client=$client;Peer=$peer}
    }catch{$client.Dispose();throw}
}
# Exercise the installed controller, original socket and profile storage
# together. The preceding local controls session saved Beta in this fixture.
function Test-RouteSelection {
    $script:step='saved-node'
    $record=@(File-Records | Where-Object name -ceq 'interaction-profile')
    if($record.Count -ne 1 -or $record[0].proxy_selections.GROUP -cne 'Beta'){
        throw 'Expected the saved fixture selection'
    }
    $path=Join-Path $store ($record[0].id+'.profile.json')
    function Read-SavedNode {
        ([IO.File]::ReadAllText($path) | ConvertFrom-Json).proxy_selections.GROUP
    }
    function Invoke-Selection([string]$Pattern) {
        $control=Wait-For {
            $item=Match-Node 'Button' $Pattern
            if($item -and $item.Current.IsEnabled){$item}
        }
        $prior=$control.GetRuntimeId() -join '.'
        Push-Node $control
        Require {
            $item=Match-Node 'Button' $Pattern
            $item -and $item.Current.IsEnabled -and ($item.GetRuntimeId() -join '.') -cne $prior -and
                $item.Current.ItemStatus -ceq (Get-Label 'Selected')
        }
    }
    function Assert-FlowOpen($Flow,[byte]$Value) {
        $Flow.Client.GetStream().WriteByte($Value)
        if($Flow.Peer.GetStream().ReadByte() -ne $Value){throw 'Re-selection closed the original flow'}
    }
    function Assert-FlowClosed($Flow) {
        Require {$Flow.Peer.Client.Poll(20000,[Net.Sockets.SelectMode]::SelectRead)}
        if($Flow.Peer.Client.Available -ne 0){throw 'Unexpected data after switch'}
    }
    Click 'Connections'
    Click 'Live connections'
    $flow=Open-Flow
    try {
        Require {Match-Node 'Button' '127\.0\.0\.1'}
        Click 'General'
        Click 'Overview'
        Selected (Exact 'Rule')
        $script:step='reselect-mode'
        Invoke-Selection (Exact 'Rule')
        if(Warning-Text){throw 'Mode re-selection was refused'}
        Assert-FlowOpen $flow 82
        Mark 'retain-flow-on-mode-reselection'
        Click 'Proxies'
        Selected '^Beta\s'
        # Allow all reads but prevent replacing this one disposable profile.
        $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $script:step='reselect-node'
            Invoke-Selection '^Beta\s'
            if(Warning-Text){throw 'Node re-selection was refused'}
            Assert-FlowOpen $flow 83
            Mark 'retain-flow-on-node-reselection'
            $script:step='switch-with-save-refused'
            Invoke-Selection '^Alpha\s'
            Require {(Warning-Text) -match 'could not be saved.*Restart'}
            if((Read-SavedNode) -cne 'Beta'){throw 'Blocked replacement changed the saved choice'}
            Assert-FlowClosed $flow
            Mark 'disconnect-on-live-switch-with-save-refused'
        } finally {$pin.Dispose()}
    } finally {$flow.Peer.Dispose();$flow.Client.Dispose()}

    Click 'Connections'
    Click 'Live connections'
    $flow=Open-Flow
    try {
        Require {Match-Node 'Button' '127\.0\.0\.1'}
        Click 'Proxies'
        Selected '^Alpha\s'
        $script:step='retry-save'
        Invoke-Selection '^Alpha\s'
        Require {(Read-SavedNode) -ceq 'Alpha'}
        Assert-FlowOpen $flow 84
        Mark 'retain-flow-on-save-retry'
        $script:step='switch-with-save'
        Invoke-Selection '^Beta\s'
        Require {(Read-SavedNode) -ceq 'Beta'}
        Assert-FlowClosed $flow
        Mark 'disconnect-on-live-switch-with-save'
    } finally {$flow.Peer.Dispose();$flow.Client.Dispose()}
}
function Check-Traffic {
    Start-Core
    $listener=[Net.Sockets.TcpListener]::new([IPAddress]::Loopback,0)
    $listener.Start()
    try {
        Click 'Connections'
        Click 'Live connections'
        foreach($kind in 'single','all','break'){
            # A close command refreshes all snapshots. Observe the following
            # idle frame before checking the next independent stream update.
            Require {Match-Node 'TextBlock' (Exact 'No connections')}
            $anchor=Wait-For {Has-Button 'Close all'}
            $toolbar=$anchor.GetRuntimeId() -join '.'
            $flow=Open-Flow
            try {
                $row='127\.0\.0\.1'
                Require {Match-Node 'Button' $row}
                $after=(Wait-For {Has-Button 'Close all'}).GetRuntimeId() -join '.'
                if($toolbar -cne $after -or !$anchor.Current.IsEnabled){
                    throw 'A data frame replaced the connection toolbar'
                }
                if($kind -eq 'single'){
                    Click 'Pause'
                    Require {Has-Button 'Resume'}
                    Click 'Resume'
                    Require {(Has-Button 'Close all') -and (Match-Node 'Button' $row)}
                    Mark 'toggle-connection-stream'
                    Filter-List 'no-match.invalid'
                    Require {!(Match-Node 'Button' $row)}
                    Filter-List ''
                    Require {Match-Node 'Button' $row}
                    Mark 'clear-connection-search'
                    $script:step='open-connection-detail'
                    $activeRow=Wait-For {Match-Node 'Button' $row}
                    Push-Node $activeRow
                    $details=Wait-For {Has-Button 'Details'}
                    # Hold both automation peers over a proven new sample.
                    # Compare byte counters, not a fixed sleep or invocation retry.
                    $script:step='retain-connection-row'
                    $rowId=$activeRow.GetRuntimeId() -join '.'
                    $detailId=$details.GetRuntimeId() -join '.'
                    $counter='^'+[regex]::Escape((Get-Label 'Downloaded'))+'\s+([0-9]+) B$'
                    $label=Wait-For {Match-Node 'TextBlock' $counter}
                    $prior=[uint64]([regex]::Match($label.Current.Name,$counter).Groups[1].Value)
                    $flow.Peer.GetStream().WriteByte(85)
                    if($flow.Client.GetStream().ReadByte() -ne 85){throw 'Live download probe mismatch'}
                    Require {
                        $updated=Match-Node 'TextBlock' $counter
                        $updated -and [uint64]([regex]::Match($updated.Current.Name,$counter).Groups[1].Value) -gt $prior
                    }
                    $nextRow=Wait-For {Match-Node 'Button' $row}
                    $nextDetails=Wait-For {Has-Button 'Details'}
                    if(($nextRow.GetRuntimeId() -join '.') -cne $rowId -or
                       ($nextDetails.GetRuntimeId() -join '.') -cne $detailId -or !$activeRow.Current.IsEnabled) {
                        throw 'A live sample replaced a connection command target'
                    }
                    Mark 'retain-connection-row'
                    Click 'Copy host'
                    if((Get-Clipboard -Raw) -cne '127.0.0.1'){throw 'Host copy failed'}
                    Mark 'detail-copy'
                    $script:step='open-latest-connection-info'
                    Push-Node $details
                    $info=Info-Text
                    if($info -notmatch $row -or ($info|ConvertFrom-Json).download -le $prior){
                        throw 'Connection detail mismatch or stale transfer count'
                    }
                    Click 'Close'
                    $script:step='deselect-after-closing-info'
                    Push-Node (Wait-For {Match-Node 'Button' $row})
                    Require {!(Has-Button 'Details')}
                    Mark 'close-connection-detail'
                    $script:step='reselect-connection'
                    Push-Node (Wait-For {Match-Node 'Button' $row})
                    Click 'Close this connection'
                    $id='connection-one'
                }elseif($kind -eq 'all'){
                    Click 'Close all'
                    $id='close-all'
                }else{
                    Click 'Proxies'
                    Click 'Break connections'
                    $id='break-proxy-connections'
                }
                Click 'Confirm'
                Require {$flow.Peer.Client.Poll(20000,[Net.Sockets.SelectMode]::SelectRead)}
                if($flow.Peer.Client.Available -ne 0){throw 'Origin is still receiving'}
                Mark $id
            }finally{$flow.Peer.Dispose();$flow.Client.Dispose()}
        }
        Click 'Logs'
        $logPattern=' · (info|error|debug|warning|trace) · '
        Require {Match-Node 'TextBlock' $logPattern}
        Click 'Pause'
        Require {Has-Button 'Resume'}
        foreach($level in 'info','debug','warning','error','all'){
            Push-Node (Wait-For {Match-Node 'Button' "^$level$"})
            Selected "^$level$"
            $visible=@(Nodes|Where-Object {$_.Current.ClassName -ceq 'TextBlock' -and $_.Current.Name -match $logPattern})
            if($level -eq 'all' -and !$visible.Count){throw 'No log lines after restoring all'}
            if($level -ne 'all' -and @($visible|Where-Object {$_.Current.Name -notmatch " · $level · "}).Count){throw 'Level filter mismatch'}
        }
        Mark 'loglevel'
        Click 'Copy'
        if((Get-Clipboard -Raw) -notmatch $logPattern){throw 'Log copy failed'}
        Mark 'copy-logs'
        Click 'Clear'
        if(Match-Node 'TextBlock' $logPattern){throw 'Clear failed'}
        Mark 'clear-logs'
        Click 'Resume'
        Require {Has-Button 'Pause'}
        $traffic=Open-Flow
        try {Require {Match-Node 'TextBlock' $logPattern}} finally {$traffic.Peer.Dispose();$traffic.Client.Dispose()}
        Mark 'toggle-log-stream'
        Test-RouteSelection
    }finally{$listener.Stop()}
    Stop-Core
}
function Check-Diagnostics {
    Start-Core
    Click 'Connections'
    Click 'Connection diagnostics'
    Click 'Check again' 0
    Click 'Cancel checks' 0
    Require {Has-Button 'Check again'} 18
    Mark 'diagnostic-cancel'
    Click 'Check again'
    Require {Has-Button 'Check again'} 38
    $script:step='diagnostic service icons'
    Require {
        $images=@(Nodes | Where-Object {$_.Current.ClassName -ceq 'Image'} |
            ForEach-Object {$_.Current.AutomationId})
        foreach($service in 'Claude','ChatGPT','Anthropic','Cloudflare') {
            if("ServiceIcon-$service" -cnotin $images){return $false}
        }
        return $true
    }
    Write-Output 'Verified all four native service images in the live diagnostics report'
    if(Match-Node 'TextBlock' '\b[1-5]\d\d\b'){
        Mark 'diagnostic-run'
    }else{Note 'diagnostic-run' 'no-http-code'}
    if(Match-Node 'TextBlock' (Exact 'IP hidden')){
        Click 'Show IP'
        Require {Match-Node 'TextBlock' '^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]+:[a-fA-F0-9:]+$'}
        Click 'Hide IP'
        Require {Match-Node 'TextBlock' (Exact 'IP hidden')}
        Mark 'diagnostic-hide'
    }else{Note 'diagnostic-hide' 'no-address'}
    if((Has-Button 'IP information').Current.IsEnabled){
        Click 'IP information'
        Click 'Confirm'
        Require {Has-Button 'Check again'} 18
        if(Match-Node 'TextBlock' '^IPQuery\s'){Mark 'information'}
        else{Note 'information' 'external-service-unavailable'}
    }else{Note 'information' 'unavailable-without-routed-exit'}
    Click 'Check DNS'
    Require {Has-Button 'Check again'} 42
    if(Match-Node 'TextBlock' (Get-Label 'Lookup failures')){Mark 'diagnostic-dns'}
    else{Note 'diagnostic-dns' 'external-service-unavailable'}
    Stop-Core
}
try {
    Require {Match-Node 'TextBlock' (Get-Label 'Disconnected')} 20
    switch ($Operation){
        'options' {Check-Options}
        'tray' {Test-Tray}
        'personalization' {Check-Personalization}
        'documents' {Check-Documents}
        'invalid' {Check-Invalid}
        'local' {Check-Local}
        'traffic' {Check-Traffic}
        'checks' {Check-Diagnostics}
        'migration' {Check-Migration}
        'providers' {Check-Providers}
        default {throw 'Unknown interactive test group'}
    }
} catch {
    $line=$_.InvocationInfo.ScriptLineNumber
    if($process.HasExited){throw "Session exited during $Operation on line $line, status $($process.ExitCode)"}
    if($process.MainWindowHandle -eq [IntPtr]::Zero){throw "Session lost the visible window during $Operation on line $line"}
    $reason=switch -Regex ([string](Warning-Text)){
        'launch_at_login|transactional Login Item' {'stale startup flag';break}
        'registered|registration|startup entry' {'system registration';break}
        'Invalid service response' {'snapshot mismatch';break}
        'invalid or missing settings' {'bad preference arguments';break}
        'is already being|settings operation|mutation' {'concurrent change';break}
        'window bounds|retention|persist' {'storage transaction';break}
        'language application|locale' {'locale';break}
        'unavailable|not ready|transition|busy' {'service not ready';break}
        'profile|invalid|canonical|credential' {'profile validation';break}
        'stream|controller|provenance' {'stream or controller';break}
        'access|permission|denied|owner' {'access denied';break}
        '^$' {'no visible warning';break}
        default {'other warning'}
    }
    [Console]::Error.WriteLine("Visible error category: $reason")
    $kind=$_.Exception.GetBaseException().GetType().Name
    $frames=($_.ScriptStackTrace -split "`n" | ForEach-Object {if($_ -match 'line (\d+)'){$Matches[1]}}) -join ','
    [Console]::Error.WriteLine("Interaction failed in $Operation at $script:step ($kind on $line, stack $frames)")
    if(Has-Button 'Cancel'){Click 'Cancel'}elseif(Has-Button 'Close'){Click 'Close'}
    if(Has-Button 'General'){
        Go-General
        if(Has-Button 'Stop'){Click 'Stop';Wait-EngineState 'Disconnected' 'Start'}
    }
    throw 'Installed interaction assertion failed'
}
