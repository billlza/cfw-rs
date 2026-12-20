# A pull request checks out its exact head, not GitHub's synthetic merge.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'An isolated GitHub-hosted runner is required'
}
$source=git rev-parse HEAD
$expectedSource=if($env:GITHUB_EVENT_NAME -ceq 'pull_request') {
    (Get-Content -LiteralPath $env:GITHUB_EVENT_PATH -Raw|ConvertFrom-Json).pull_request.head.sha
} else { $env:GITHUB_SHA }
if($LASTEXITCODE -or $source -cnotmatch '^[0-9a-f]{40}$' -or $source -cne $expectedSource){throw 'Checkout differs from event'}
return $source
