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
$functions = @('Assert-A750P0V3Nonce','Assert-A750P0V3RelativePath','Get-A750P0V3ExpectedFiles',
    'Get-A750P0V3JobDiagnostic','Save-A750P0V3JobDiagnostic')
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

# These are fabricated job-shaped values, never real jobs or remoting calls.
$nonce = 'b' * 32
$fakeError = [pscustomobject]@{
    Exception=New-Object InvalidOperationException('fabricated Guest execution failure')
    FullyQualifiedErrorId='FakeGuestError'
    CategoryInfo=[pscustomobject]@{ Category='OperationStopped' }
    InvocationInfo='DO_NOT_SERIALIZE_INVOCATION'
    TargetObject='DO_NOT_SERIALIZE_TARGET'
}
$fakeChild = [pscustomobject]@{
    Id=2; State='Failed'
    JobStateInfo=[pscustomobject]@{Reason=(New-Object InvalidOperationException('fabricated child reason'))}
    Error=@($fakeError); Credential='DO_NOT_SERIALIZE_CREDENTIAL'; Output=@('DO_NOT_SERIALIZE_OUTPUT')
}
$fakeJob = [pscustomobject]@{
    Id=1; State='Failed'
    JobStateInfo=[pscustomobject]@{Reason=(New-Object InvalidOperationException('fabricated parent reason'))}
    Error=@(); ChildJobs=@($fakeChild); Arguments=@('DO_NOT_SERIALIZE_ARGUMENTS')
}
$diagnostic = Get-A750P0V3JobDiagnostic $fakeJob $nonce 'guest-operation'
if ($diagnostic.Schema -cne 'CNG_A750P0_V3_HOST_JOB_DIAGNOSTIC_V1' -or
    $diagnostic.RunNonce -cne $nonce -or $diagnostic.Role -cne 'guest-operation' -or
    $diagnostic.Job.State.Text -cne 'Failed' -or
    $diagnostic.Job.Reason.Message.Text -cne 'fabricated parent reason' -or
    $diagnostic.Children.Count -ne 1 -or
    $diagnostic.Children[0].Reason.Message.Text -cne 'fabricated child reason' -or
    $diagnostic.Children[0].Errors.Count -ne 1 -or
    $diagnostic.Children[0].Errors[0].Exception.Message.Text -cne 'fabricated Guest execution failure' -or
    $diagnostic.Children[0].Errors[0].FullyQualifiedErrorId.Text -cne 'FakeGuestError') {
    throw 'HOST_JOB_DIAGNOSTIC_FAILED_REASON_OR_CHILD_ERROR_LOST'
}
if (($diagnostic | ConvertTo-Json -Depth 12) -match 'DO_NOT_SERIALIZE') {
    throw 'HOST_JOB_DIAGNOSTIC_SERIALIZED_UNREVIEWED_FIELDS'
}
$cases = 2

$running = [pscustomobject]@{ Id=3; State='Running'; Error=@(); ChildJobs=@() }
$diagnostic = Get-A750P0V3JobDiagnostic $running $nonce 'exact-parent-rescue'
if ($diagnostic.Job.State.Text -cne 'Running' -or $null -ne $diagnostic.Job.Reason -or
    $diagnostic.Job.Errors.Count -ne 0 -or $diagnostic.Children.Count -ne 0) {
    throw 'HOST_JOB_DIAGNOSTIC_TIMEOUT_OR_MISSING_REASON_SHAPE'
}
$cases++

$fallback = [pscustomobject]@{ JobStateInfo=[pscustomobject]@{State='Completed';Reason=$null} }
$diagnostic = Get-A750P0V3JobDiagnostic $fallback $nonce 'final-guest-guard'
if ($diagnostic.Job.State.Text -cne 'Completed' -or $diagnostic.Job.Errors.Count -ne 0) {
    throw 'HOST_JOB_DIAGNOSTIC_OPTIONAL_FIELDS_OR_STATE_FALLBACK'
}
$cases++

$longError = [pscustomobject]@{
    Exception=(New-Object InvalidOperationException(('e' * 5000)))
    FullyQualifiedErrorId=('i' * 2000)
    CategoryInfo=[pscustomobject]@{Category=('c' * 500)}
}
$wideChild = [pscustomobject]@{
    State=('s' * 500); JobStateInfo=[pscustomobject]@{Reason=(New-Object InvalidOperationException(('r' * 8000)))}
    Error=@($longError) * 9
}
$wideJob = [pscustomobject]@{ State='Failed'; Error=@(); ChildJobs=@($wideChild) * 9 }
$diagnostic = Get-A750P0V3JobDiagnostic $wideJob $nonce 'guest-operation'
$first = $diagnostic.Children[0]
if ($diagnostic.Children.Count -ne 8 -or -not $diagnostic.ChildJobsTruncated -or
    $first.State.Text.Length -ne 64 -or -not $first.State.Truncated -or
    $first.Reason.Message.Text.Length -ne 2048 -or -not $first.Reason.Message.Truncated -or
    $first.Errors.Count -ne 8 -or -not $first.ErrorsTruncated -or
    $first.Errors[0].Exception.Message.Text.Length -ne 1024 -or -not $first.Errors[0].Exception.Message.Truncated -or
    $first.Errors[0].FullyQualifiedErrorId.Text.Length -ne 256 -or
    $first.Errors[0].Category.Text.Length -ne 128 -or
    [Text.Encoding]::UTF8.GetByteCount(($diagnostic|ConvertTo-Json -Depth 12)) -gt 1048576) {
    throw 'HOST_JOB_DIAGNOSTIC_UNBOUNDED_TEXT_OR_COLLECTION'
}
$cases++

foreach ($parameters in @(
    @($null,$nonce,'guest-operation'), @($fakeJob,'invalid','guest-operation'), @($fakeJob,$nonce,'../escape')
)) {
    $rejected=$false
    try { Get-A750P0V3JobDiagnostic $parameters[0] $parameters[1] $parameters[2] | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw 'HOST_JOB_DIAGNOSTIC_INVALID_IDENTITY_ACCEPTED' }
    $cases++
}

# Stub only the JSON writer. No files, actual jobs or OS operations are used.
$script:diagnosticWriteFails = $false
$script:savedDiagnostic = $null
function Write-A750P0V3NewJson {
    param([string]$Path, [object]$Record)
    if ($script:diagnosticWriteFails) { throw 'FABRICATED_DIAGNOSTIC_PERSISTENCE_FAILURE' }
    $script:savedDiagnostic=[pscustomobject]@{Path=$Path;Record=$Record}
}
$cleanup = New-Object 'System.Collections.Generic.List[string]'
$primary = 'ORIGINAL_PRIMARY_ERROR'
Save-A750P0V3JobDiagnostic $fakeJob 'C:\fabricated-owned-stage' $nonce 'guest-operation' $cleanup
if ($cleanup.Count -ne 0 -or $null -eq $script:savedDiagnostic -or
    -not $script:savedDiagnostic.Path.EndsWith('guest-operation-job-diagnostic.json') -or
    $script:savedDiagnostic.Record.Job.State.Text -cne 'Failed') {
    throw 'HOST_JOB_DIAGNOSTIC_PERSISTENCE_PROJECTION_OR_PATH'
}
$cases++
$script:diagnosticWriteFails=$true
Save-A750P0V3JobDiagnostic $fakeJob 'C:\fabricated-owned-stage' $nonce 'guest-operation' $cleanup
if ($cleanup.Count -ne 1 -or
    $cleanup[0] -cne 'JOB_DIAGNOSTIC_PERSISTENCE_guest-operation: FABRICATED_DIAGNOSTIC_PERSISTENCE_FAILURE' -or
    $primary -cne 'ORIGINAL_PRIMARY_ERROR') {
    throw 'HOST_JOB_DIAGNOSTIC_PERSISTENCE_REPLACED_PRIMARY_OR_WAS_LOST'
}
$cases++
$diagnosticCalls=@($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Save-A750P0V3JobDiagnostic'
},$true))
if ($diagnosticCalls.Count -ne 3) { throw 'HOST_JOB_DIAGNOSTIC_ALL_THREE_LIFECYCLES_REQUIRED' }
foreach ($binding in @(
    @('guest-operation','$job'), @('exact-parent-rescue','$rescue'), @('final-guest-guard','$guestAfterJob')
)) {
    $calls=@($diagnosticCalls | Where-Object {$_.Extent.Text.Contains("'"+$binding[0]+"'")})
    if ($calls.Count -ne 1 -or -not $calls[0].Extent.Text.Contains($binding[1])) {
        throw 'HOST_JOB_DIAGNOSTIC_WRONG_JOB_BINDING'
    }
    $call=$calls[0]
    $owner=$call.Parent
    while ($null -ne $owner -and -not ($owner -is [Management.Automation.Language.TryStatementAst] -and
        $null -ne $owner.Finally -and $owner.Finally.Extent.StartOffset -le $call.Extent.StartOffset -and
        $owner.Finally.Extent.EndOffset -ge $call.Extent.EndOffset)) { $owner=$owner.Parent }
    if ($null -eq $owner) { throw 'HOST_JOB_DIAGNOSTIC_MUST_COVER_FAILURE_AND_TIMEOUT_FINALLY' }
    $removals=@($owner.Finally.FindAll({param($node)
        $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Remove-Job'
    },$true) | Where-Object {$_.Extent.Text.Contains($binding[1])})
    if ($removals.Count -ne 1 -or $call.Extent.StartOffset -ge $removals[0].Extent.StartOffset) {
        throw 'HOST_JOB_DIAGNOSTIC_MUST_PRECEDE_OWNED_JOB_REMOVAL'
    }
    $cases++
}
Write-Host ('A750P0_V3_HOST_JOB_DIAGNOSTIC_PURE_CASES=' + $cases)
Write-Host 'A750P0_V3_HOST_PURE_VALIDATORS_AND_PENDING_GATE_PASSED=True'
