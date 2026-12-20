param([int]$ProcessId, [ValidateSet("start","stop","quit","system-on","system-off","tun-on","tun-off","join","leave")][string]$Operation,[string]$LabelFile=(Join-Path $PSScriptRoot "expected-labels.json"))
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
$root=[System.Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
function Find-DesktopControl([string]$Class,[string]$Value) {
    $until=[datetime]::UtcNow.AddSeconds(15)
    do {
        $nodes=$root.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
        $item=$nodes|Where-Object {$_.Current.ClassName -eq $Class -and $_.Current.Name -cmatch $Value}|Select-Object -First 1
        if($item){return $item}
        Start-Sleep -Milliseconds 250
    }while([datetime]::UtcNow -lt $until)
    $labels=($nodes|Where-Object {$_.Current.ClassName -eq 'Button'}|ForEach-Object {$_.Current.Name}) -join ' '
    throw "Could not find $Class $Value in $labels"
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
    $control=Find-DesktopControl 'ToggleSwitch' $selector
    $toggle=$control.GetCurrentPattern($pattern)
    if(!$control.Current.IsEnabled -or [int]$toggle.Current.ToggleState -ne [int](!$On)){
        throw "Unexpected initial state for $Name"
    }
    $oldId=($control.GetRuntimeId() -join '.')
    $toggle.Toggle()
    # Wait for the confirmed state after the Rust command has completed and
    # the dashboard has replaced the initiating control with a new snapshot.
    $until=[datetime]::UtcNow.AddSeconds(35)
    $statusName='^●\s+'+[Regex]::Escape((Get-Label $Status))+'$'
    do {
        Start-Sleep -Milliseconds 350
        $nodes=$root.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
        $item=$nodes|Where-Object {$_.Current.ClassName -eq 'ToggleSwitch' -and $_.Current.Name -cmatch $selector}|Select-Object -First 1
        $phase=$nodes|Where-Object {$_.Current.ClassName -eq 'TextBlock' -and $_.Current.Name -cmatch $statusName}|Select-Object -First 1
        if($phase -and $item -and $item.Current.IsEnabled -and
           ($item.GetRuntimeId() -join '.') -ne $oldId -and
           [int]$item.GetCurrentPattern($pattern).Current.ToggleState -eq [int]$On){return}
    }while([datetime]::UtcNow -lt $until)
    throw "Timed out waiting for $Operation"
}
if($Operation -eq 'start'){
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
    Invoke-DesktopControl (Get-Label 'Start')
    $null=Find-DesktopControl 'TextBlock' (Get-Label 'Local proxy')
    $port=(Find-DesktopControl 'Button' '^[1-9][0-9]{3,4}$').Current.Name
    Write-Output $port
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
    $null=Find-DesktopControl 'TextBlock' (Get-Label 'Disconnected')
}else{
    Invoke-DesktopControl (Get-Label 'About & Feedback')
    Invoke-DesktopControl (Get-Label 'Quit Clash for Windows')
}
