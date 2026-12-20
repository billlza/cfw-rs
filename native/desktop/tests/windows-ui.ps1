param([Parameter(Mandatory)][int]$ProcessId,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
$p=Get-Process -Id $ProcessId
if($p.MainWindowTitle -ne 'Clash for Windows'){throw 'Unexpected application'}
$modules=$p.Modules.ModuleName
if(-not ($modules -contains 'Microsoft.UI.Xaml.dll')){throw 'WinUI has not loaded'}
if($modules -match 'webview2|msedge'){throw 'A browser module is loaded'}
$root=[System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
$scope=[System.Windows.Automation.TreeScope]::Descendants
function Get-NativeNodes {
    $root.FindAll($scope,[System.Windows.Automation.Condition]::TrueCondition)
}
function Invoke-NativeButton([string]$Label) {
    $button=Get-NativeNodes|Where-Object {$_.Current.ClassName -eq 'Button' -and $_.Current.Name -ceq $Label}|Select-Object -First 1
    if(!$button){throw "Missing button $Label"}
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 500
}
$results=@()
$pages=@('常规','代理','配置文件','提供者','日志','连接','规则','设置','关于与反馈')
foreach($label in @('常规','运行概览','常规设置','运行概览','代理','配置文件','提供者','日志','连接','连接诊断','实时连接','规则','设置','关于与反馈','常规','运行概览')){
    Invoke-NativeButton $label
    $nodes=Get-NativeNodes
    $captions=@($nodes|Where-Object {$_.Current.ClassName -eq 'TextBlock'}|ForEach-Object {$_.Current.Name})
    $marker=switch($label){
        '常规' {'Clash for Windows'}
        '运行概览' {'Claude'}
        '常规设置' {'TUN MTU'}
        '连接诊断' {'系统请求路径'}
        '实时连接' {'实时连接  *'}
        default {$label}
    }
    if(!($captions -like $marker)){throw "Page not shown $label"}
    if($pages -contains $label -and $label -ne '常规' -and @($captions|Where-Object {$_ -ceq $label}).Count -lt 2){throw "Missing page heading $label"}
    $results+=[ordered]@{screen=$label;elements=$nodes.Count}
}
$results|ConvertTo-Json|Set-Content -Encoding utf8 (Join-Path $OutputPath 'navigation.json')
"Verified $($results.Count) navigation actions on $($pages.Count) pages"
