# Test the same single-file layout as prepare_update_finisher. No SDK, DLL
# or working-directory dependency is allowed before transaction admission.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Run on a clean hosted worker'}
$evidence=Join-Path $env:RUNNER_TEMP 'standalone-finisher'
New-Item -Type Directory $evidence | Out-Null
$binary=Join-Path $evidence 'Clash for Windows.exe'
Copy-Item -LiteralPath 'target/native-dev/Clash for Windows.exe' -Destination $binary
$cases = @(
  @{ name='no-handoff'; arguments=@('--finish-update-v1', '83e63d5a-83dd-4bbc-a0c4-7bf0dfcd7331'); exit=70; message='Windows update finisher:' },
  @{ name='invalid-finisher-transaction'; arguments=@('--finish-update-v1', 'not-a-transaction'); exit=64; message='Windows update argument admission:' },
  @{ name='invalid-update-restart'; arguments=@('--resume-update-v1', 'not-a-transaction'); exit=78; message='update restart admission failed:' },
  @{ name='apple-maintenance-refused'; arguments=@('--service-maintenance-v2', 'status'); exit=64; message='startup argument admission failed:' }
)
foreach ($case in $cases) {
  $start = [System.Diagnostics.ProcessStartInfo]::new()
  $start.FileName = $binary
  $start.WorkingDirectory = $evidence
  $start.UseShellExecute = $false
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($argument in $case.arguments) { $start.ArgumentList.Add($argument) }
  $process = [System.Diagnostics.Process]::new()
  $process.StartInfo = $start
  try {
    if (-not $process.Start()) { throw "Cannot start copied desktop: $($case.name)" }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $exited = $process.WaitForExit(15000)
    if (-not $exited) {
      $process.Kill($true)
      $process.WaitForExit()
    }
    $output = $stdout.GetAwaiter().GetResult()
    $errors = $stderr.GetAwaiter().GetResult()
    if ($output.Length -ne 0) {throw "Unexpected output for $($case.name)"}
    if (-not $exited) { throw "Copied desktop startup admission timed out: $($case.name)" }
    if ($process.ExitCode -ne $case.exit -or -not $errors.Contains($case.message)) {
      throw "Copied desktop did not reach the expected admission boundary: $($case.name), exit=$($process.ExitCode)"
    }
    Write-Host "$($case.name) rejected with $($process.ExitCode)"
  } finally { $process.Dispose() }
}
