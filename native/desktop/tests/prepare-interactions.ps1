param([Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:CFW_NATIVE_SERVICE_MUTATION_TESTS -cne '1' -or $env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$') {
    throw 'Requires disposable installed Windows validation'
}
cargo build --locked -p cfw-windows-storage -p cfw-core
if($LASTEXITCODE){throw 'Storage build failed'}
$prepare=Join-Path $Evidence 'prepare-records.exe'
rustc --edition=2024 -Dwarnings -L dependency=target/debug/deps --extern cfw_core=target/debug/libcfw_core.rlib --extern cfw_windows_storage=target/debug/libcfw_windows_storage.rlib "$PSScriptRoot/interaction_records.rs" -o $prepare
if($LASTEXITCODE){throw 'Record preparation build failed'}
& $prepare
if($LASTEXITCODE){throw 'Record preparation failed'}
$url="https://raw.githubusercontent.com/billlza/cfw-rs/$env:GITHUB_SHA/native/desktop/tests/fixtures/interaction-nodes.yaml"
$body=@"
proxies:
  - {name: LocalProbe, type: socks5, server: local.invalid, port: 1080}
proxy-providers:
  HostedNodes: {type: http, url: '$url', interval: 3600}
proxy-groups:
  - {name: PROXY, type: select, proxies: [LocalProbe], use: [HostedNodes]}
rules:
  - MATCH,PROXY
"@
[IO.File]::WriteAllText((Join-Path $Evidence 'provider-example.yaml'),$body)
