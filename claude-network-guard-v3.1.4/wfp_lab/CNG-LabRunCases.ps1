# CNG v3.1.4 local-only test runner. Runs ONLY CNG-LabProbe.exe, never WFP writer.
# Usage inside disconnected CNG-WFP-Lab: .\CNG-LabRunCases.ps1 -Stage Baseline
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('Baseline', 'RuleActive', 'Recovered')]
    [string]$Stage
)
$ErrorActionPreference = 'Stop'
$machine = Get-CimInstance Win32_ComputerSystem
if ($machine.Manufacturer -ne 'Microsoft Corporation' -or $machine.Model -ne 'Virtual Machine') {
    throw 'Refused: not a recognized Hyper-V VM. This does not prove VM identity.'
}
$up = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
if ($up.Count -gt 0) {
    throw 'Refused: an active network adapter was detected. Keep the experiment VM disconnected.'
}
$probe = Join-Path $env:TEMP 'CNG-Lab\CNG-LabProbe.exe'
if (-not (Test-Path -LiteralPath $probe -PathType Leaf)) {
    throw ('Probe is missing from expected path: ' + $probe)
}
$cases = @(
    @{ Name='TCP4-Allow-7898'; Args=@('--tcp', '127.0.0.1', '7898'); ActiveSuccess=$true },
    @{ Name='TCP4-Block-7899'; Args=@('--tcp', '127.0.0.1', '7899'); ActiveSuccess=$false },
    @{ Name='UDP4-Block-7898'; Args=@('--udp', '127.0.0.1', '7898'); ActiveSuccess=$false },
    @{ Name='TCP6-Block-7898'; Args=@('--tcp', '::1', '7898'); ActiveSuccess=$false },
    @{ Name='UDP6-Block-7898'; Args=@('--udp', '::1', '7898'); ActiveSuccess=$false }
)
Write-Host ('===== CNG LOCAL PROBE: ' + $Stage + ' =====')
Write-Host ('VM manufacturer/model: ' + $machine.Manufacturer + ' / ' + $machine.Model)
Write-Host ('Active adapters: ' + $up.Count)
Write-Host ('Probe path: ' + $probe)
Write-Host ('Probe SHA256: ' + (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash)
Write-Host ('Timestamp (UTC): ' + [DateTime]::UtcNow.ToString('o'))
$failedCount = 0
foreach ($case in $cases) {
    $expectedSuccess = ($Stage -ne 'RuleActive') -or $case.ActiveSuccess
    Write-Host ('--- ' + $case.Name + ' expected=' + $(if ($expectedSuccess) {'SUCCESS'} else {'FAILED'}))
    $argsToPass = [string[]]$case.Args
    & $probe @argsToPass
    $exit = $LASTEXITCODE
    $observedSuccess = ($exit -eq 0)
    $matched = ($observedSuccess -eq $expectedSuccess)
    Write-Host ('CaseResult: matched=' + $matched + ' exit_code=' + $exit)
    if (-not $matched) { $failedCount++ }
}
Write-Host ('===== END: ' + $Stage + ' mismatches=' + $failedCount + ' =====')
Write-Host 'Important: matching failures alone do not prove WFP attribution.'
if ($failedCount -gt 0) { exit 1 }
exit 0
