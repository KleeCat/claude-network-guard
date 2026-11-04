# Pure parser/validation checks. Never enables a gate or calls Hyper-V/Direct.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot 'wfp_lab\A750P0-V3-HOST-RUNTIME-REVIEW.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw ('HOST_DRIVER_PARSE: ' + ($errors.Message -join '|')) }
$statements = @($ast.EndBlock.Statements)
if ($statements[0].Extent.Text -cne "`$RuntimeAuthorization = 'NOT_GRANTED'" -or
    $statements[1].Extent.Text -notmatch "A750P0_V3_RUNTIME_NOT_GRANTED") {
    throw 'HOST_DRIVER_FIRST_EXECUTABLE_GATE_REQUIRED'
}
$functions = @('Assert-A750P0V3Nonce','Assert-A750P0V3RelativePath','Get-A750P0V3ExpectedFiles')
foreach ($name in $functions) {
    $matches = @($ast.FindAll({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    },$true))
    if ($matches.Count -ne 1) { throw 'HOST_DRIVER_PURE_FUNCTION_MISSING' }
    . ([scriptblock]::Create($matches[0].Extent.Text))
}
Assert-A750P0V3Nonce ('a' * 32)
foreach ($value in @('',('A' * 32),('a' * 31),('a' * 33),'..\escape','00000000-0000-0000-0000-000000000000')) {
    $rejected = $false
    try { Assert-A750P0V3Nonce $value } catch { $rejected = $true }
    if (-not $rejected) { throw 'HOST_DRIVER_NONCE_VALIDATION_BYPASS' }
}
Assert-A750P0V3RelativePath 'wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp'
foreach ($value in @('', '../escape', 'a/../escape', '/root', 'C:/root', 'a\b', 'a//b', './x', 'x y', 'x:stream')) {
    $rejected = $false
    try { Assert-A750P0V3RelativePath $value } catch { $rejected = $true }
    if (-not $rejected) { throw 'HOST_DRIVER_PACKAGE_PATH_ESCAPE' }
}
$files = @(Get-A750P0V3ExpectedFiles)
if ($files.Count -ne 21 -or @($files | Sort-Object -Unique).Count -ne 21 -or
    @($files | Where-Object { $_ -match '\.(exe|obj|dll|pdb)$' }).Count -ne 0) {
    throw 'HOST_DRIVER_SOURCE_BUNDLE_SCOPE'
}
# Calling the whole original script is safe only after its exact first guard
# was checked above. No parameter is mandatory, so no prompt can precede it.
$denied = $false
try { & $path } catch {
    if ($_.Exception.Message -cne 'A750P0_V3_RUNTIME_NOT_GRANTED') { throw }
    $denied = $true
}
if (-not $denied) { throw 'HOST_DRIVER_PENDING_GATE_DID_NOT_DENY' }
Write-Host 'A750P0_V3_HOST_PURE_VALIDATORS_AND_PENDING_GATE_PASSED=True'
