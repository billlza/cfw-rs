param([Parameter(Mandatory)][string]$Executable,[string]$LabelFile=(Join-Path $PSScriptRoot "expected-labels.json"))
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
function Use-Desktop([string]$Expected,[string[]]$Clicks,[switch]$ForceExit) {
    $p=Start-Process -FilePath $Executable -PassThru
    try {
        $deadline=[datetime]::UtcNow.AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 300
            $p.Refresh()
        } while (!$p.HasExited -and ($p.MainWindowHandle -eq [IntPtr]::Zero) -and [datetime]::UtcNow -lt $deadline)
        if ($p.HasExited -or ($p.MainWindowHandle -eq [IntPtr]::Zero)){throw "Restart failed: $($p.ExitCode)"}
        $root=[System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
        function Get-Controls {
            $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
        }
        $until=[datetime]::UtcNow.AddSeconds(12)
        do {
            Start-Sleep -Milliseconds 350
            $names=@(Get-Controls|Where-Object {$_.Current.ClassName -eq 'TextBlock'}|ForEach-Object {$_.Current.Name})
        } while ($names -cnotcontains $Expected -and [datetime]::UtcNow -lt $until)
        if($names -cnotcontains $Expected){throw "Window did not restore $Expected"}
        foreach($name in $Clicks){
            $display=Get-Label $name
            $item=Get-Controls | Where-Object {$_.Current.ClassName -eq 'Button' -and $_.Current.Name -ceq $display} | Select-Object -First 1
            if(!$item){throw "Button not found: $name"}
            $item.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
            Start-Sleep -Milliseconds 550
            if ($name -ceq 'Settings') {
                $defaults=[ordered]@{
                    'Hide timed-out nodes by default'=$false
                    'Close connections after a node or mode change'=$true
                    'Show process'=$true
                }
                foreach ($key in $defaults.Keys) {
                    $title=Get-Label $key
                    $controls=@(Get-Controls | Where-Object {
                        $_.Current.ClassName -ceq 'ToggleSwitch' -and $_.Current.Name -ceq $title
                    })
                    if ($controls.Count -ne 1) {throw "Missing session option after restart: $key"}
                    $switch=$controls[0].GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
                    if ([int]$switch.Current.ToggleState -ne [int]$defaults[$key]) {
                        throw "Session option incorrectly persisted: $key"
                    }
                }
                Write-Output 'Verified session defaults after restart'
            }
        }
        if($ForceExit){
            if(!$p.WaitForExit(15000)){throw 'Force exit did not finish'}
            if($p.ExitCode -ne 1){throw "Force exit returned $($p.ExitCode), expected 1"}
            Write-Output 'INTERACTION PASS force-quit-app'
            return
        }
        if(!$p.CloseMainWindow() -or !$p.WaitForExit(15000) -or $p.ExitCode -ne 0){throw 'Exit failed'}
    } finally {
        if (!$p.HasExited) {$p.Kill()}
        $p.Dispose()
    }
}
Use-Desktop 'Claude' @('Settings','General','General settings','Connections','Connection diagnostics')
Use-Desktop (Get-Label 'System request path') @('Live connections','General')
Use-Desktop 'TUN MTU' @('Overview')
Use-Desktop 'Claude' @()
Write-Output 'Verified page and both tab selections across process restarts'
Use-Desktop 'Claude' @('About & Feedback','Force Quit','Confirm') -ForceExit
