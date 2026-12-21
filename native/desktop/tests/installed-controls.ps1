param([int]$ProcessId, [ValidateSet("configure","start","stop","quit","system-on","system-off","tun-on","tun-off","join","leave","preferences","options","personalization","tray","documents","invalid","local","traffic","checks","migration","providers")][string]$Operation,[string]$LabelFile=(Join-Path $PSScriptRoot "expected-labels.json"))
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$expectedLabels=[IO.File]::ReadAllText($LabelFile)|ConvertFrom-Json
$locale=switch -Regex ([Globalization.CultureInfo]::CurrentCulture.Name){
    '^zh-(TW|HK|MO|Hant)' {2;break}
    '^zh' {1;break}
    '^ja' {3;break}
    default {0}
}
function Get-Label([string]$Name) {
    if(!$expectedLabels.$Name){throw "Unknown label: $Name"}
    $expectedLabels.$Name[$locale]
}
$deadline=[datetime]::UtcNow.AddSeconds(35)
do {
    $process=Get-Process -Id $ProcessId
    if ($process.MainWindowHandle -ne [IntPtr]::Zero -and $process.MainWindowTitle -eq 'Clash for Windows') {break}
    Start-Sleep -Milliseconds 350
} while ([datetime]::UtcNow -lt $deadline)
if ($process.MainWindowHandle -eq [IntPtr]::Zero -or $process.MainWindowTitle -cne 'Clash for Windows'){throw 'Installed main window never appeared'}
$windowHandle=$process.MainWindowHandle
function Read-DesktopTree([DateTime]$Until) {
    # A theme change may replace an automation peer during FindAll. Only
    # retry that read, on the same process and window, within the caller's
    # deadline. Never repeat a button invocation, toggle, or field edit.
    for ($attempt=1; $attempt -le 3; $attempt++) {
        $process.Refresh()
        if ($process.HasExited -or $process.MainWindowHandle -ne $windowHandle -or
            $process.MainWindowTitle -cne 'Clash for Windows') {
            throw 'Installed window identity changed during observation'
        }
        $root=[System.Windows.Automation.AutomationElement]::FromHandle($windowHandle)
        if (!$root -or $root.Current.ProcessId -ne $ProcessId) {
            throw 'Installed automation peer belongs to a different process'
        }
        try {
            $tree=$root.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
            return $tree
        } catch {
            if ($_.Exception.GetBaseException() -isnot [System.Windows.Automation.ElementNotAvailableException] -or
                $attempt -ge 3 -or [DateTime]::UtcNow.AddMilliseconds(100) -ge $Until) {
                throw
            }
            [Console]::Error.WriteLine("Retrying stale WinUI tree observation $attempt during $Operation")
            Start-Sleep -Milliseconds 100
        }
    }
}
function Find-DesktopControl([string]$Class,[string]$Value) {
    $until=[datetime]::UtcNow.AddSeconds(15)
    do {
        $nodes=Read-DesktopTree $until
        $item=$nodes|Where-Object {$_.Current.ClassName -eq $Class -and $_.Current.Name -cmatch $Value}|Select-Object -First 1
        if($item){return $item}
        Start-Sleep -Milliseconds 250
    }while([datetime]::UtcNow -lt $until)
    $labels=($nodes|Where-Object {$_.Current.ClassName -eq 'Button'}|ForEach-Object {$_.Current.Name}) -join ' '
    throw "Could not find $Class $Value in $labels"
}
function Assert-EngineNotFailed($Nodes) {
    $failed='^●\s+'+[regex]::Escape((Get-Label 'Connection failed'))+'$'
    $bad=$Nodes | Where-Object {$_.Current.ClassName -ceq 'TextBlock' -and $_.Current.Name -cmatch $failed} | Select-Object -First 1
    if(!$bad){return}
    $warning=$Nodes | Where-Object {$_.Current.AutomationId -ceq 'DesktopWarning'} | Select-Object -First 1
    $category=switch -Regex ([string]$warning.Current.Name){
        'deadline|timed out|timeout' {'deadline';break}
        'CleanupUnproven|cleanup|restoration' {'cleanup';break}
        'lease|heartbeat' {'lease';break}
        'authority|service|unavailable' {'service';break}
        '^$' {'no visible warning';break}
        default {'unclassified'}
    }
    throw "Engine entered failure state during $Operation ($category)"
}
function Wait-EngineState([string]$Status,[string]$NextAction) {
    # Match the bounded observation used for integration switches. A button
    # can already say Start during teardown; it must also be enabled and
    # accompanied by the correct phase. Do not invoke the action a second time.
    $until=[DateTime]::UtcNow.AddSeconds(35)
    $phase='^●\s+'+[regex]::Escape((Get-Label $Status))+'$'
    $next=Get-Label $NextAction
    do {
        try {
            $nodes=Read-DesktopTree $until
            $state=$nodes | Where-Object {$_.Current.ClassName -ceq 'TextBlock' -and $_.Current.Name -cmatch '^●\s+'} | Select-Object -First 1
            $action=$nodes | Where-Object {$_.Current.ClassName -ceq 'Button' -and $_.Current.Name -ceq $next} | Select-Object -First 1
            Assert-EngineNotFailed $nodes
            if($state.Current.Name -cmatch $phase -and $action -and $action.Current.IsEnabled){return}
        } catch {
            if($_.Exception.GetBaseException() -isnot [System.Windows.Automation.ElementNotAvailableException]){throw}
        }
        Start-Sleep -Milliseconds 250
    } while([DateTime]::UtcNow -lt $until)
    throw "Engine never confirmed $Status with enabled $NextAction during $Operation"
}
function Read-MixedPort {
    # Engine state and the effective runtime settings are independent replies.
    # Never mistake TUN MTU or a placeholder for the listener's actual port.
    $until=[datetime]::UtcNow.AddSeconds(15)
    do {
        try {
            $ports=@(Read-DesktopTree $until | Where-Object {
                $_.Current.AutomationId -ceq 'MixedPort' -and $_.Current.ClassName -ceq 'Button'
            })
            if($ports.Count -gt 1){throw 'Ambiguous mixed port controls'}
            if($ports.Count -eq 1){
                $value=$ports[0].Current.Name
                if($value -cmatch '^[1-9][0-9]{0,4}$' -and [int]$value -le 65535){return [int]$value}
            }
        }catch{
            if($_.Exception.GetBaseException() -isnot [System.Windows.Automation.ElementNotAvailableException]){throw}
        }
        Start-Sleep -Milliseconds 200
    }while([datetime]::UtcNow -lt $until)
    throw 'No verified mixed port in the runtime snapshot'
}
function Invoke-DesktopControl([string]$Title) {
    $Title=[Regex]::Escape($Title)
    $item=Find-DesktopControl 'Button' "^$Title$"
    $item.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 600
}
function Set-Integration([string]$Name,[bool]$On,[string]$Status){
    $pattern=[System.Windows.Automation.TogglePattern]::Pattern
    $selector='^'+[Regex]::Escape($Name)+'$'
    # Acquire a stable element before sending the single toggle. Never replay a
    # COM failure: the first action might already have reached the coordinator.
    $oldId=$null
    for ($attempt=1; $attempt -le 8; $attempt++) {
        $control=Find-DesktopControl 'ToggleSwitch' $selector
        $toggle=$control.GetCurrentPattern($pattern)
        if(!$control.Current.IsEnabled -or [int]$toggle.Current.ToggleState -ne [int](!$On)){
            throw "Unexpected initial state for $Name"
        }
        $currentId=($control.GetRuntimeId() -join '.')
        if ($currentId -ceq $oldId){break}
        $oldId=$currentId
        Start-Sleep -Milliseconds 300
    }
    if ($attempt -gt 8){throw "Unstable $Name control"}
    try { $toggle.Toggle() }
    catch {
        $current=Find-DesktopControl 'ToggleSwitch' $selector
        $replaced=(($current.GetRuntimeId() -join '.') -cne $oldId)
        throw "Single $Name toggle failed. Control replaced=$replaced, HRESULT=$($_.Exception.HResult)"
    }
    # Wait for the confirmed state after the Rust command has completed and
    # the dashboard has replaced the initiating control with a new snapshot.
    $until=[datetime]::UtcNow.AddSeconds(35)
    $statusName='^●\s+'+[Regex]::Escape((Get-Label $Status))+'$'
    do {
        Start-Sleep -Milliseconds 350
        $nodes=Read-DesktopTree $until
        Assert-EngineNotFailed $nodes
        $item=$nodes|Where-Object {$_.Current.ClassName -eq 'ToggleSwitch' -and $_.Current.Name -cmatch $selector}|Select-Object -First 1
        $phase=$nodes|Where-Object {$_.Current.ClassName -eq 'TextBlock' -and $_.Current.Name -cmatch $statusName}|Select-Object -First 1
        if($phase -and $item -and $item.Current.IsEnabled -and
           ($item.GetRuntimeId() -join '.') -ne $oldId -and
           [int]$item.GetCurrentPattern($pattern).Current.ToggleState -eq [int]$On){return}
    }while([datetime]::UtcNow -lt $until)
    throw "Timed out waiting for $Operation"
}
if($Operation -in 'configure','start'){
    $null=Find-DesktopControl 'TextBlock' (Get-Label 'Disconnected')
    Invoke-DesktopControl (Get-Label 'Profiles')
    Invoke-DesktopControl (Get-Label 'Import from text')
    $box=Find-DesktopControl 'TextBox' '.*'
    $box.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('{"outbounds":[{"type":"direct","tag":"direct"}]}')
    Invoke-DesktopControl (Get-Label 'Apply')
    $option=Find-DesktopControl 'Button' ('^'+[Regex]::Escape((Get-Label 'Select'))+'$')
    if ($option.Current.IsEnabled) { Invoke-DesktopControl (Get-Label 'Select') }
    $until=[datetime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 250
        $option=Find-DesktopControl 'Button' ('^'+[Regex]::Escape((Get-Label 'Select'))+'$')
    }while ($option.Current.IsEnabled -and [datetime]::UtcNow -lt $until)
    if ($option.Current.IsEnabled) {throw 'Profile selection did not settle'}
    Invoke-DesktopControl (Get-Label 'General')
    Invoke-DesktopControl (Get-Label 'General settings')
    if($Operation -eq 'configure'){
        Wait-EngineState 'Disconnected' 'Start'
        return
    }
    Invoke-DesktopControl (Get-Label 'Start')
    Wait-EngineState 'Local proxy' 'Stop'
    $port=Read-MixedPort
    Write-Output $port
}elseif($Operation -eq 'preferences'){
    Invoke-DesktopControl (Get-Label 'Access scope…')
    $null=Find-DesktopControl 'TextBlock' (Get-Label 'Network settings')
    Invoke-DesktopControl (Get-Label 'Cancel')
    Invoke-DesktopControl (Get-Label 'Settings')
    Invoke-DesktopControl (Get-Label 'Automation')
    $key=Find-DesktopControl 'TextBox' (Get-Label 'Show dashboard')
    $key.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('Control+Shift+P')
    Invoke-DesktopControl (Get-Label 'Add network rule')
    $null=Find-DesktopControl 'ComboBox' '.*'
    Invoke-DesktopControl (Get-Label 'Add network rule')
    function Get-RuleButtons([string]$Key) {
        $title=Get-Label $Key
        Read-DesktopTree ([datetime]::UtcNow.AddSeconds(10)) | Where-Object {
            $_.Current.ClassName -ceq 'Button' -and $_.Current.Name -ceq $title
        }
    }
    $rows=@(Get-RuleButtons 'Remove rule')
    $enabledMoves=@(Get-RuleButtons 'Move up' | Where-Object {$_.Current.IsEnabled})
    if ($rows.Count -ne 2 -or $enabledMoves.Count -ne 1) { throw 'Unexpected rule editing state' }
    $first=$rows[0].GetRuntimeId() -join '.'
    $enabledMoves[0].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 600
    $moved=@(Get-RuleButtons 'Remove rule')
    if ($moved.Count -ne 2 -or ($moved[1].GetRuntimeId() -join '.') -cne $first) {
        throw 'The first rule did not change position'
    }
    Invoke-DesktopControl (Get-Label 'Remove rule')
    if (@(Get-RuleButtons 'Remove rule').Count -ne 1 -or
        @(Get-RuleButtons 'Move up' | Where-Object {$_.Current.IsEnabled}).Count -ne 0) {
        throw 'Removing a rule did not recalculate the remaining controls'
    }
    Write-Output 'Verified network rule ordering and removal before cancellation'
    Invoke-DesktopControl (Get-Label 'Cancel')
    Invoke-DesktopControl (Get-Label 'Automation')
    $key=Find-DesktopControl 'TextBox' (Get-Label 'Show dashboard')
    if($key.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value){
        throw 'Cancelled shortcut change was persisted'
    }
    Invoke-DesktopControl (Get-Label 'Cancel')
    # Inspect the rendered client, never the desktop. Keep only numeric
    # samples in memory. A solid black, empty or unchanged frame cannot pass.
    Add-Type -AssemblyName System.Drawing
    Add-Type -TypeDefinition @'
using System;
using System.Drawing;
using System.Runtime.InteropServices;
public static class NativeTheme {
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h, out Rectangle r);
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h, IntPtr dc, uint options);
    [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
    public static double Luminance(IntPtr h) {
        var previous = SetThreadDpiAwarenessContext(new IntPtr(-4));
        try {
            Rectangle area;
            if(!GetClientRect(h,out area) || area.Width<500 || area.Height<300)
                throw new InvalidOperationException("No usable WinUI client");
            using(var bmp=new Bitmap(area.Width,area.Height)){
                using(var g=Graphics.FromImage(bmp)){
                    IntPtr dc = g.GetHdc();
                    try {
                        if(!PrintWindow(h,dc,3)) throw new InvalidOperationException("WinUI read failed");
                    } finally { g.ReleaseHdc(dc); }
                }
                double sum = 0;
                int count = 0;
                for(int x=16; x<area.Width-16; x+=19)
                    for(int y=16; y<area.Height-16; y+=19){
                        var c=bmp.GetPixel(x,y);
                        sum += .21*c.R+.72*c.G+.07*c.B;
                        count++;
                    }
                return sum/count;
            }
        } finally { SetThreadDpiAwarenessContext(previous); }
    }
}
'@ -ReferencedAssemblies System.Drawing
    $system=[NativeTheme]::Luminance($process.MainWindowHandle)
    foreach($choice in @('light','dark','system')){
        Invoke-DesktopControl (Get-Label $choice)
        $until=[datetime]::UtcNow.AddSeconds(8)
        do {
            Start-Sleep -Milliseconds 350
            $caption=[regex]::Escape((Get-Label $choice))
            $entry=Find-DesktopControl 'Button' "^$caption$"
            $selected=$entry.Current.ItemStatus -ceq (Get-Label 'Selected')
            $sample=[NativeTheme]::Luminance($process.MainWindowHandle)
            $matchesChoice=switch($choice){
                'dark' { $sample -gt 10 -and $sample -lt 130 }
                'light' { $sample -gt 175 }
                'system' { [math]::Abs($sample-$system) -lt 20 }
            }
        }while((!$matchesChoice -or !$selected) -and [datetime]::UtcNow -lt $until)
        if(!$selected){
            $warning=Read-DesktopTree $until |
                Where-Object {$_.Current.AutomationId -ceq 'DesktopWarning'} | Select-Object -First 1
            $reason=switch -Regex ([string]$warning.Current.Name) {
                'launch_at_login|registration|Login Item|display status' {'registration';break}
                'preference|settings|access denied' {'settings I/O';break}
                'invalid or missing|unknown command' {'command arguments';break}
                'busy|unavailable' {'not ready';break}
                '^$' {'no visible error';break}
                default {'other UI error'}
            }
            throw "The native preference snapshot did not confirm $choice ($reason)"
        }
        if(!$matchesChoice){throw "Rendered theme mismatch for $choice, luminance $sample"}
        Write-Output "WinUI $choice luminance $([math]::Round($sample,1))"
    }
    Invoke-DesktopControl (Get-Label 'Profiles')
    Invoke-DesktopControl (Get-Label 'Edit outbounds section')
    $field=Find-DesktopControl 'TextBox' ([regex]::Escape((Get-Label 'Profile text')))
    $pattern=[System.Windows.Automation.ValuePattern]::Pattern
    $originalText=$field.GetCurrentPattern($pattern).Current.Value
    if($originalText -notmatch '"outbounds"'){throw 'The selected profile did not open'}
    $invalid='{"outbounds":['
    $field.GetCurrentPattern($pattern).SetValue($invalid)
    Invoke-DesktopControl (Get-Label 'Apply')
    $until=[datetime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 250
        $message=Read-DesktopTree $until |
            Where-Object {$_.Current.AutomationId -ceq 'SheetValidation' -and $_.Current.Name.Length -gt 0} | Select-Object -First 1
    }while(!$message -and [datetime]::UtcNow -lt $until)
    if(!$message){throw 'The invalid document must produce a visible validation error'}
    $field=Find-DesktopControl 'TextBox' ([regex]::Escape((Get-Label 'Profile text')))
    $draft=$field.GetCurrentPattern($pattern).Current
    if($draft.IsReadOnly -or $draft.Value -cne $invalid){throw 'A rejected profile must stay editable'}
    Invoke-DesktopControl (Get-Label 'Cancel')
    Invoke-DesktopControl (Get-Label 'Edit route section')
    $field=Find-DesktopControl 'TextBox' ([regex]::Escape((Get-Label 'Profile text')))
    if($field.GetCurrentPattern($pattern).Current.Value -cne $originalText){throw 'The rejected edit changed the stored profile'}
    Invoke-DesktopControl (Get-Label 'Cancel')
    Write-Output 'Verified section editors, rejected draft retention and unchanged saved profile'
    Invoke-DesktopControl (Get-Label 'Rename')
    $name=Find-DesktopControl 'TextBox' '.*'
    $name.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('CFW revision check')
    Invoke-DesktopControl (Get-Label 'Apply')
    $null=Find-DesktopControl 'TextBlock' '^CFW revision check\s*$'
    Invoke-DesktopControl (Get-Label 'Credentials')
    $null=Find-DesktopControl 'TextBlock' ([regex]::Escape((Get-Label 'No credentials required')))
    Invoke-DesktopControl (Get-Label 'Close')
    Invoke-DesktopControl (Get-Label 'Update all')
    $updated=[regex]::Escape((Get-Label 'Updated subscriptions'))
    $local=[regex]::Escape((Get-Label 'Local profiles skipped'))
    $null=Find-DesktopControl 'TextBlock' ("$updated\s+0\s+$local\s+1")
    Invoke-DesktopControl (Get-Label 'Close')
    Write-Output 'Verified native rename, empty credential requirements and local-only subscription update'
    Invoke-DesktopControl (Get-Label 'General')
}elseif($Operation -eq 'system-on' -or $Operation -eq 'join'){
    Set-Integration (Get-Label 'System Proxy') $true 'Connected'
}elseif($Operation -eq 'system-off'){
    Set-Integration (Get-Label 'System Proxy') $false 'Local proxy'
}elseif($Operation -eq 'leave'){
    Set-Integration (Get-Label 'System Proxy') $false 'Connected'
}elseif($Operation -eq 'tun-on'){
    Set-Integration 'TUN' $true 'Connected'
}elseif($Operation -eq 'tun-off'){
    Set-Integration 'TUN' $false 'Local proxy'
}elseif($Operation -eq 'stop'){
    Invoke-DesktopControl (Get-Label 'Stop')
    Wait-EngineState 'Disconnected' 'Start'
}elseif($Operation -ne 'quit'){
    $actions=Join-Path (Split-Path $LabelFile) 'interactions.ps1'
    & ([scriptblock]::Create([IO.File]::ReadAllText($actions)))
}else{
    Invoke-DesktopControl (Get-Label 'About & Feedback')
    Invoke-DesktopControl (Get-Label 'Quit Clash for Windows')
}
