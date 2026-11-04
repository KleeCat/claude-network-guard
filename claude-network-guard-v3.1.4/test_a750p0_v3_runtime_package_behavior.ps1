# Exercise only filesystem validators against an inert, freshly generated bundle.
# No operation script body, Guest query, compiler or executable is invoked.
param([Parameter(Mandatory=$true)][string]$PackageRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$hostPath = Join-Path $PSScriptRoot 'wfp_lab\A750P0-V3-HOST-RUNTIME-REVIEW.ps1'
$guestPath = Join-Path $PSScriptRoot 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
$definitions = @{
    $hostPath = @('Get-A750P0V3Hash','Assert-A750P0V3NoReparse','Assert-A750P0V3RelativePath','Get-A750P0V3ExpectedFiles','Assert-A750P0V3InputPackage')
    $guestPath = @('Get-V3RuntimeSha256','Assert-V3RuntimeLocalPath','Get-V3RuntimeSourceNames','Assert-V3RuntimePackage')
}
foreach ($path in $definitions.Keys) {
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
    if ($errors.Count -ne 0) { throw 'RUNTIME_PACKAGE_TEST_PARSE_FAILED' }
    foreach ($name in $definitions[$path]) {
        $matches=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
        if ($matches.Count -ne 1) { throw 'RUNTIME_PACKAGE_TEST_FUNCTION_REQUIRED' }
        . ([scriptblock]::Create($matches[0].Extent.Text))
    }
}
$hostText=[IO.File]::ReadAllText($hostPath)
$expectedSharedManifestSha256=[regex]::Match($hostText,"expectedSharedManifestSha256 = '([A-F0-9]{64})'").Groups[1].Value
$expectedRuntimeReviewSha256=[regex]::Match($hostText,"expectedRuntimeReviewSha256 = '([A-F0-9]{64})'").Groups[1].Value
$expectedScopeDigest=[regex]::Match($hostText,"expectedScopeDigest = '([A-F0-9]{64})'").Groups[1].Value
$indexHash=Get-A750P0V3Hash (Join-Path $PackageRoot 'package.json')
$hostResult=Assert-A750P0V3InputPackage $PackageRoot $indexHash $expectedScopeDigest $hostPath
if ($hostResult.Files.Count -ne 21) { throw 'RUNTIME_PACKAGE_HOST_SCOPE' }
$guestResult=Assert-V3RuntimePackage $PackageRoot $indexHash $expectedSharedManifestSha256 $expectedRuntimeReviewSha256 $expectedScopeDigest
if ($guestResult.Count -ne 17) { throw 'RUNTIME_PACKAGE_GUEST_SOURCE_SCOPE' }
$cases=2
function Assert-PackageRejected {
    param([scriptblock]$Action)
    $rejected=$false
    try { & $Action | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw 'RUNTIME_PACKAGE_TAMPER_ACCEPTED' }
    $script:cases++
}
$candidate=Join-Path $PackageRoot 'wfp_lab\CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp'
$original=[IO.File]::ReadAllBytes($candidate)
try {
    [IO.File]::AppendAllText($candidate,"`n// deliberately altered test copy`n")
    Assert-PackageRejected { Assert-A750P0V3InputPackage $PackageRoot $indexHash $expectedScopeDigest $hostPath }
    Assert-PackageRejected { Assert-V3RuntimePackage $PackageRoot $indexHash $expectedSharedManifestSha256 $expectedRuntimeReviewSha256 $expectedScopeDigest }
} finally { [IO.File]::WriteAllBytes($candidate,$original) }
$extra=Join-Path $PackageRoot 'unexpected.exe'
try {
    [IO.File]::WriteAllBytes($extra,[byte[]]@(0,1,2))
    Assert-PackageRejected { Assert-A750P0V3InputPackage $PackageRoot $indexHash $expectedScopeDigest $hostPath }
    Assert-PackageRejected { Assert-V3RuntimePackage $PackageRoot $indexHash $expectedSharedManifestSha256 $expectedRuntimeReviewSha256 $expectedScopeDigest }
} finally { Remove-Item -LiteralPath $extra -ErrorAction Stop }
Write-Host ('A750P0_V3_PACKAGE_PURE_CASES='+$cases)
Write-Host 'A750P0_V3_RUNTIME_PACKAGE_VALIDATORS_PASSED_NO_RUNTIME=True'
