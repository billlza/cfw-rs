param([Parameter(Mandatory)][int]$ProcessId,[Parameter(Mandatory)][string]$OutputPath,[string]$LabelFile=(Join-Path $PSScriptRoot "expected-labels.json"))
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
New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
$p=Get-Process -Id $ProcessId
if($p.MainWindowTitle -ne 'Clash for Windows'){throw 'Unexpected application'}
$modules=$p.Modules.ModuleName
if(-not ($modules -contains 'Microsoft.UI.Xaml.dll')){throw 'WinUI has not loaded'}
if($modules -match 'webview2|msedge'){throw 'A browser module is loaded'}
$original=$p.MainWindowHandle
$second=Start-Process -FilePath $p.Path -PassThru
try {
    if (!$second.WaitForExit(13000) -or $second.ExitCode -ne 0){throw 'A second dashboard instance did not exit cleanly'}
    $p.Refresh()
    if ($p.HasExited -or $p.MainWindowHandle -ne $original -or !$p.Responding){throw 'Lost the original window'}
    Write-Output 'Verified exclusive dashboard ownership'
} finally {
    if (!$second.HasExited){$second.Kill()}
    $second.Dispose()
}
$root=[System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
$scope=[System.Windows.Automation.TreeScope]::Descendants
function Get-NativeNodes {
    $root.FindAll($scope,[System.Windows.Automation.Condition]::TrueCondition)
}
function Invoke-NativeButton([string]$Label) {
    $display=Get-Label $Label
    $button=Get-NativeNodes|Where-Object {$_.Current.ClassName -eq 'Button' -and $_.Current.Name -ceq $display}|Select-Object -First 1
    if(!$button){throw "Missing button $Label"}
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 500
}
function Get-SessionSwitch([string]$Name, [bool]$Expected) {
    $title=Get-Label $Name
    $controls=@(Get-NativeNodes | Where-Object {
        $_.Current.ClassName -eq 'ToggleSwitch' -and $_.Current.Name -ceq $title
    })
    if ($controls.Count -ne 1 -or !$controls[0].Current.IsEnabled) {throw "Missing session option $Name"}
    $toggle=$controls[0].GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    if ([int]$toggle.Current.ToggleState -ne [int]$Expected) {throw "Incorrect session option $Name"}
    return $toggle
}
$sessionDefaults=[ordered]@{
    'Hide timed-out nodes by default'=$false
    'Close connections after a node or mode change'=$true
    'Show process'=$true
}
$results=@()
$pages=@('General','Proxies','Profiles','Providers','Logs','Connections','Rules','Settings','About & Feedback')
foreach($label in @('General','Overview','General settings','Overview','Proxies','Profiles','Providers','Logs','Connections','Connection diagnostics','Live connections','Rules','Settings','About & Feedback','General','Overview')){
    Invoke-NativeButton $label
    $nodes=Get-NativeNodes
    $captions=@($nodes|Where-Object {$_.Current.ClassName -eq 'TextBlock'}|ForEach-Object {$_.Current.Name})
    $marker=switch($label){
        'General' {'Clash for Windows'}
        'Overview' {'Claude'}
        'General settings' {'TUN MTU'}
        'Connection diagnostics' {Get-Label 'System request path'}
        'Live connections' { (Get-Label 'Live connections') + '  *' }
        default {Get-Label $label}
    }
    if(!($captions -like $marker)){throw "Page not shown $label"}
    if($pages -contains $label -and $label -ne 'General' -and @($captions|Where-Object {$_ -ceq $marker}).Count -lt 2){throw "Missing page heading $label"}
    if ($label -ceq 'Overview') {
        foreach($service in 'Claude','ChatGPT','Anthropic','Cloudflare') {
            $images=@($nodes | Where-Object { $_.Current.AutomationId -ceq "ServiceIcon-$service" })
            if($images.Count -ne 1 -or $images[0].Current.ClassName -cne 'Image' -or
                $images[0].Current.BoundingRectangle.Width -lt 16 -or $images[0].Current.BoundingRectangle.Height -lt 16) {
                throw "Missing or empty native overview icon for $service"
            }
        }
        Write-Output 'Verified all four native service images in Overview'
    }
    if ($label -ceq 'Connection diagnostics') {
        $udp=Get-Label 'Check UDP'
        if(!($nodes | Where-Object {$_.Current.ClassName -eq 'Button' -and $_.Current.Name -ceq $udp})){throw 'Incomplete diagnostics panel'}
    }
    if ($label -ceq 'Live connections') {
        Invoke-NativeButton 'Ascending order'
        Invoke-NativeButton 'Descending order'
        Write-Output 'Verified bidirectional connection sort controls'
    }
    if ($label -ceq 'Settings') {
        foreach ($key in $sessionDefaults.Keys) {
            $switch=Get-SessionSwitch $key $sessionDefaults[$key]
            $switch.Toggle()
            Start-Sleep -Milliseconds 200
        }
        Invoke-NativeButton 'Logs'
        Invoke-NativeButton 'Settings'
        foreach ($key in $sessionDefaults.Keys) {
            $null=Get-SessionSwitch $key (!$sessionDefaults[$key])
        }
        Write-Output 'Verified three session switches across page changes'
    }
    if ($label -ceq 'Profiles') {
        Invoke-NativeButton 'Import from text'
        $caption=Get-Label 'Profile text'
        $editor=Get-NativeNodes | Where-Object {$_.Current.ClassName -eq 'TextBox' -and $_.Current.Name -ceq $caption}
        if(@($editor).Count -ne 1){throw 'Expected exactly one accessible profile editor'}
        $text=$editor.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        $text.SetValue('cancelled profile editor test')
        if ($text.Current.Value -cne 'cancelled profile editor test'){throw 'Native text editing failed'}
        Invoke-NativeButton 'Cancel'
        if(Get-NativeNodes | Where-Object {$_.Current.ClassName -eq 'TextBox' -and $_.Current.Name -ceq $caption}){throw 'Editor did not close'}
        Write-Output 'Verified native text editing and cancellation'
    }
    $results+=[ordered]@{screen=$label;elements=$nodes.Count}
}
$results|ConvertTo-Json|Set-Content -Encoding utf8 (Join-Path $OutputPath 'navigation.json')
"Verified $($results.Count) navigation actions on $($pages.Count) pages"
