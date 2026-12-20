param([int]$ProcessId, [ValidateSet("start","stop","quit")][string]$Operation)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$deadline=[datetime]::UtcNow.AddSeconds(35)
do {
    $process=Get-Process -Id $ProcessId
    if ($process.MainWindowHandle -and $process.MainWindowTitle -eq 'Clash for Windows') {break}
    Start-Sleep -Milliseconds 350
} while ([datetime]::UtcNow -lt $deadline)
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
    $item=Find-DesktopControl 'Button' "^$Title$"
    $item.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 600
}
if($Operation -eq 'start'){
    $null=Find-DesktopControl 'TextBlock' '未连接'
    Invoke-DesktopControl '配置文件'
    Invoke-DesktopControl '从文本导入'
    $box=Find-DesktopControl 'TextBox' '.*'
    $box.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('{"outbounds":[{"type":"direct","tag":"direct"}]}')
    Invoke-DesktopControl '应用'
    Invoke-DesktopControl '选择'
    Invoke-DesktopControl '常规'
    Invoke-DesktopControl '常规设置'
    Invoke-DesktopControl '启动'
    $null=Find-DesktopControl 'TextBlock' '本地代理'
    $port=(Find-DesktopControl 'Button' '^[1-9][0-9]{3,4}$').Current.Name
    Write-Output $port
}elseif($Operation -eq 'stop'){
    Invoke-DesktopControl '停止'
    $null=Find-DesktopControl 'TextBlock' '未连接'
}else{
    Invoke-DesktopControl '关于与反馈'
    Invoke-DesktopControl '退出 Clash for Windows'
}
