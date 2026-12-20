param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
function Use-Desktop([string]$Expected,[string[]]$Clicks) {
    $p=Start-Process -FilePath $Executable -PassThru
    try {
        $deadline=[datetime]::UtcNow.AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 300
            $p.Refresh()
        } while (!$p.HasExited -and !$p.MainWindowHandle -and [datetime]::UtcNow -lt $deadline)
        if ($p.HasExited -or !$p.MainWindowHandle){throw "Restart failed: $($p.ExitCode)"}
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
            $item=Get-Controls | Where-Object {$_.Current.ClassName -eq 'Button' -and $_.Current.Name -ceq $name} | Select-Object -First 1
            if(!$item){throw "Button not found: $name"}
            $item.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
            Start-Sleep -Milliseconds 550
        }
        if(!$p.CloseMainWindow() -or !$p.WaitForExit(15000) -or $p.ExitCode -ne 0){throw 'Exit failed'}
    } finally {
        if (!$p.HasExited) {$p.Kill()}
        $p.Dispose()
    }
}
Use-Desktop 'Claude' @('常规设置','连接','连接诊断')
Use-Desktop '系统请求路径' @('实时连接','常规')
Use-Desktop 'TUN MTU' @('运行概览')
Use-Desktop 'Claude' @()
Write-Output 'Verified page and both tab selections across process restarts'
