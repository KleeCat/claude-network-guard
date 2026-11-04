# Parser/constructed checks and local inert-child policy tests. No gate, VM or WFP execution.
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

# Exercise the exact remote wrapper with inert files. It is AST-extracted: no
# HOST top-level code, Hyper-V operation, Guest driver or Writer is executed.
$invocationFunctions = @($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -ceq 'Get-A750P0V3GuestInvocation'
},$true))
if ($invocationFunctions.Count -ne 1) { throw 'HOST_GUEST_INVOCATION_FACTORY_REQUIRED' }
. ([scriptblock]::Create($invocationFunctions[0].Extent.Text))
$invocation = Get-A750P0V3GuestInvocation
$testDirectory = Join-Path ([IO.Path]::GetTempPath()) ('cng-policy-inert-' + [guid]::NewGuid().ToString('N'))
$testNonce = [guid]::NewGuid().ToString('N')
$testPackage = Join-Path $testDirectory ('CNG-A750P0-V3-Package-' + $testNonce)
$testDriver = Join-Path $testPackage 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
$callCount = Join-Path $testPackage 'inert-call-count.txt'
$inertSource = @'
param([string]$PackageRoot,[string]$RunNonce,[string]$ScopeDigest,[string]$ApprovalReference,[string]$ExpectedPackageManifestSha256)
$countPath = Join-Path $PackageRoot 'inert-call-count.txt'
$count = [int]([IO.File]::ReadAllText($countPath))
[IO.File]::WriteAllText($countPath,[string]($count + 1))
[pscustomobject]@{Marker='INERT_SCRIPT_ONLY';RunNonce=$RunNonce}
'@
$policyCases = 0
try {
    [IO.Directory]::CreateDirectory((Split-Path -Parent $testDriver)) | Out-Null
    function Invoke-ConstructedPolicyCase {
        param([string]$Case)
        # All policy commands in this function's dynamic scope are fabricated.
        # The wrapper still pins/hashes and invokes the inert file itself.
        $state = @{ Process='Restricted'; Effective='Restricted'; MachinePolicy='Undefined';
            UserPolicy='Undefined'; SetCalls=(New-Object 'System.Collections.Generic.List[string]') }
        if ($Case -ceq 'managed-machine') { $state.MachinePolicy='Restricted' }
        if ($Case -ceq 'managed-user-permissive') { $state.UserPolicy='Bypass' }
        function Get-ExecutionPolicy {
            param([string]$Scope='', [object]$ErrorAction)
            if ($Scope -ceq '') { return $state.Effective }
            return $state[$Scope]
        }
        function Set-ExecutionPolicy {
            param([string]$Scope,[string]$ExecutionPolicy,[switch]$Force,[object]$ErrorAction)
            if ($Scope -cne 'Process') { throw 'TEST_PERSISTENT_POLICY_MUTATION' }
            $state.SetCalls.Add($ExecutionPolicy)
            if ($ExecutionPolicy -ceq 'Bypass') {
                if ($Case -cne 'ineffective') { $state.Process='Bypass'; $state.Effective='Bypass' }
                if ($Case -ceq 'set-partial-failure') { throw 'INERT_SET_PARTIAL_FAILURE' }
            } else {
                if ($Case -ceq 'long-primary-and-restore-failure') { throw ('INERT_LONG_RESTORE_' + ('r' * 5000)) }
                if ($Case -in @('restore-failure','primary-and-restore-failure')) { throw 'INERT_RESTORE_FAILURE' }
                if ($Case -cne 'restore-mismatch') { $state.Process=$ExecutionPolicy; $state.Effective=$ExecutionPolicy }
            }
        }
        $source = $inertSource
        if ($Case -in @('driver-failure','primary-and-restore-failure')) {
            $source += "`nthrow 'INERT_GUEST_PRIMARY'`n"
        }
        if ($Case -ceq 'long-primary-and-restore-failure') { $source += "`nthrow ('INERT_LONG_PRIMARY_' + ('p' * 5000))`n" }
        [IO.File]::WriteAllText($testDriver,$source)
        [IO.File]::WriteAllText($callCount,'0')
        $driverHash=(Get-FileHash -LiteralPath $testDriver -Algorithm SHA256).Hash
        if ($Case -ceq 'wrong-hash') { $driverHash='0' * 64 }
        $chosenDriver=$testDriver
        $chosenRoot=$testPackage
        if ($Case -ceq 'wrong-path') {
            $chosenDriver=Join-Path $testPackage 'wrong.ps1'
            [IO.File]::WriteAllText($chosenDriver,$source)
        }
        if ($Case -ceq 'unc-root') { $chosenRoot='\\uncontacted-server\inert-only' }
        if ($Case -ceq 'relative-root') { $chosenRoot='relative\inert-only' }
        if ($Case -ceq 'ads-driver') { $chosenDriver=$testDriver + ':inert-only' }
        if ($Case -ceq 'metachar-root') { $chosenRoot=$testPackage + '&inert-only' }
        if ($Case -ceq 'traversal-driver') {
            $chosenDriver=Join-Path $testPackage 'wfp_lab\..\wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
        }
        $parameters=@($chosenDriver,$chosenRoot,$testNonce,('A' * 64),'INERT_TEST_ONLY',('B' * 64),$driverHash)
        $message=$null
        $output=@()
        try { $output=@(& $invocation @parameters) } catch { $message=$_.Exception.Message }
        $actualCalls=[int]([IO.File]::ReadAllText($callCount))
        switch ($Case) {
            'success' {
                if ($null -ne $message -or $output.Count -ne 1 -or
                    $output[0].Marker -cne 'INERT_SCRIPT_ONLY' -or $actualCalls -ne 1 -or
                    ($state.SetCalls -join ',') -cne 'Bypass,Restricted') { throw 'POLICY_MOCK_SUCCESS_OR_ONCE_FAILED' }
            }
            'driver-failure' {
                if ($message -cne 'INERT_GUEST_PRIMARY' -or $actualCalls -ne 1 -or $output.Count -ne 0) {
                    throw 'POLICY_MOCK_PRIMARY_FAILURE_LOST'
                }
            }
            'primary-and-restore-failure' {
                if ($message -notmatch 'PRIMARY: INERT_GUEST_PRIMARY; A750P0_V3_GUEST_INVOCATION_CLEANUP_FAILED: POLICY_RESTORE_SET: INERT_RESTORE_FAILURE' -or
                    $actualCalls -ne 1 -or $output.Count -ne 0) { throw 'POLICY_MOCK_DUAL_FAILURE_LOST' }
            }
            'long-primary-and-restore-failure' {
                if ($message.Length -gt 2048 -or $message -notmatch '^PRIMARY: INERT_LONG_PRIMARY_' -or
                    $message -notmatch 'A750P0_V3_GUEST_INVOCATION_CLEANUP_FAILED: POLICY_RESTORE_SET: INERT_LONG_RESTORE_' -or
                    $message -notmatch 'POLICY_RESTORE_VERIFY: A750P0_V3_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED' -or
                    $message -notmatch '\.\.\.\[truncated\]' -or $actualCalls -ne 1 -or $output.Count -ne 0) {
                    throw 'POLICY_MOCK_LONG_PRIMARY_HID_CLEANUP'
                }
            }
            'restore-failure' {
                if ($message -notmatch 'A750P0_V3_GUEST_INVOCATION_CLEANUP_FAILED: POLICY_RESTORE_SET: INERT_RESTORE_FAILURE' -or
                    $actualCalls -ne 1 -or $output.Count -ne 0) { throw 'POLICY_MOCK_RESTORE_FAILURE_FALSE_SUCCESS' }
            }
            'restore-mismatch' {
                if ($message -notmatch 'A750P0_V3_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED' -or
                    $actualCalls -ne 1 -or $output.Count -ne 0) { throw 'POLICY_MOCK_RESTORE_MISMATCH_FALSE_SUCCESS' }
            }
            'ineffective' {
                if ($message -cne 'A750P0_V3_GUEST_PROCESS_POLICY_NOT_EFFECTIVE' -or $actualCalls -ne 0 -or
                    ($state.SetCalls -join ',') -cne 'Bypass,Restricted') { throw 'POLICY_MOCK_INEFFECTIVE_NOT_CLOSED' }
            }
            'set-partial-failure' {
                if ($message -cne 'INERT_SET_PARTIAL_FAILURE' -or $actualCalls -ne 0 -or
                    ($state.SetCalls -join ',') -cne 'Bypass,Restricted') { throw 'POLICY_MOCK_PARTIAL_SET_NOT_RESTORED' }
            }
            default {
                $expected = switch ($Case) {
                    'managed-machine' { 'A750P0_V3_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW' }
                    'managed-user-permissive' { 'A750P0_V3_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW' }
                    'wrong-hash' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_HASH' }
                    'wrong-path' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_PATH' }
                    'unc-root' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_LOCAL_PATH' }
                    'relative-root' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_LOCAL_PATH' }
                    'ads-driver' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_LOCAL_PATH' }
                    'metachar-root' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_LOCAL_PATH' }
                    'traversal-driver' { 'A750P0_V3_GUEST_DRIVER_INVOCATION_CANONICAL_PATH' }
                    default { throw 'POLICY_UNKNOWN_TEST_CASE' }
                }
                if ($message -cne $expected -or $actualCalls -ne 0 -or $state.SetCalls.Count -ne 0 -or $output.Count -ne 0) {
                    throw ('POLICY_MOCK_PREMUTATION_REJECTION_FAILED: ' + $Case + ': ' + $message)
                }
            }
        }
        if ($Case -notin @('restore-failure','primary-and-restore-failure','long-primary-and-restore-failure','restore-mismatch') -and
            ($state.Process -cne 'Restricted' -or $state.Effective -cne 'Restricted')) {
            throw 'POLICY_MOCK_PRIOR_STATE_NOT_RESTORED'
        }
    }
    foreach ($caseName in @('success','driver-failure','managed-machine','managed-user-permissive',
        'wrong-path','wrong-hash','unc-root','relative-root','ads-driver','metachar-root','traversal-driver',
        'ineffective','set-partial-failure','restore-failure','primary-and-restore-failure',
        'long-primary-and-restore-failure','restore-mismatch')) {
        Invoke-ConstructedPolicyCase $caseName
        $policyCases++
    }

    # Real policy behavior is confined to a new local PowerShell child. Loading
    # this harness starts with Bypass, then it explicitly enters Restricted and
    # proves direct file invocation is denied before exercising the wrapper.
    $childPath=Join-Path $testDirectory 'inert-policy-child.ps1'
    $childSource=@'
param([string]$HostSource,[string]$Package,[string]$Nonce)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$tokens=$null; $parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($HostSource,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'INERT_CHILD_PARSE' }
$factories=@($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-A750P0V3GuestInvocation'
},$true))
if ($factories.Count -ne 1) { throw 'INERT_CHILD_FACTORY' }
. ([scriptblock]::Create($factories[0].Extent.Text))
$invoke=Get-A750P0V3GuestInvocation
$driver=Join-Path $Package 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
$countPath=Join-Path $Package 'inert-call-count.txt'
$source="param([string]`$PackageRoot,[string]`$RunNonce,[string]`$ScopeDigest,[string]`$ApprovalReference,[string]`$ExpectedPackageManifestSha256)`n" +
    "`$p=Join-Path `$PackageRoot 'inert-call-count.txt'; `$n=[int]([IO.File]::ReadAllText(`$p)); [IO.File]::WriteAllText(`$p,[string](`$n+1)); [pscustomobject]@{Marker='INERT_SCRIPT_ONLY';RunNonce=`$RunNonce}`n"
$before=@{}
foreach ($scope in @('MachinePolicy','UserPolicy','CurrentUser','LocalMachine','Process')) {
    $before[$scope]=[string](Get-ExecutionPolicy -Scope $scope)
}
$initialEnvironment=[Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process')
if ($before.MachinePolicy -cne 'Undefined' -or $before.UserPolicy -cne 'Undefined') {
    throw 'INERT_POLICY_TEST_REQUIRES_UNMANAGED_CHILD'
}
$realCases=0
try {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Restricted -Force
    if ([string](Get-ExecutionPolicy) -cne 'Restricted') { throw 'INERT_CHILD_RESTRICTED_NOT_EFFECTIVE' }
    [IO.File]::WriteAllText($driver,$source)
    [IO.File]::WriteAllText($countPath,'0')
    $denied=$false
    try { & $driver -PackageRoot $Package -RunNonce $Nonce | Out-Null } catch {
        if ($_.Exception -isnot [Management.Automation.PSSecurityException]) { throw }
        $denied=$true
    }
    if (-not $denied -or [IO.File]::ReadAllText($countPath) -cne '0') { throw 'INERT_CHILD_RESTRICTED_DID_NOT_DENY_FILE' }
    $realCases++
    foreach ($mode in @('success','failure')) {
        $body=$source
        if ($mode -ceq 'failure') { $body+="throw 'INERT_REAL_PRIMARY'`n" }
        [IO.File]::WriteAllText($driver,$body)
        [IO.File]::WriteAllText($countPath,'0')
        $hash=(Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash
        $oldEnvironment=[Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process')
        $output=@(); $errorText=$null
        try { $output=@(& $invoke $driver $Package $Nonce ('A' * 64) 'INERT_TEST_ONLY' ('B' * 64) $hash) }
        catch { $errorText=$_.Exception.Message }
        if ([IO.File]::ReadAllText($countPath) -cne '1') { throw 'INERT_REAL_INVOCATION_NOT_EXACTLY_ONCE' }
        if ([string](Get-ExecutionPolicy -Scope Process) -cne 'Restricted' -or
            [string](Get-ExecutionPolicy) -cne 'Restricted' -or
            [Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -cne $oldEnvironment) {
            throw 'INERT_REAL_POLICY_OR_ENV_NOT_RESTORED'
        }
        if ($mode -ceq 'success') {
            if ($null -ne $errorText -or $output.Count -ne 1 -or $output[0].Marker -cne 'INERT_SCRIPT_ONLY') {
                throw ('INERT_REAL_SUCCESS_FAILED: ' + $errorText)
            }
        } elseif ($errorText -cne 'INERT_REAL_PRIMARY' -or $output.Count -ne 0) { throw 'INERT_REAL_PRIMARY_LOST_OR_PARTIAL_OUTPUT' }
        $realCases++
    }
    # Undefined must restore the original absence/value of the environment
    # variable as well as the effective policy inherited from persistent scopes.
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Undefined -Force
    $undefinedEnvironment=[Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process')
    $undefinedEffective=[string](Get-ExecutionPolicy)
    [IO.File]::WriteAllText($driver,$source)
    [IO.File]::WriteAllText($countPath,'0')
    $hash=(Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash
    $output=@(& $invoke $driver $Package $Nonce ('A' * 64) 'INERT_TEST_ONLY' ('B' * 64) $hash)
    if ($output.Count -ne 1 -or [IO.File]::ReadAllText($countPath) -cne '1' -or
        [string](Get-ExecutionPolicy -Scope Process) -cne 'Undefined' -or
        [string](Get-ExecutionPolicy) -cne $undefinedEffective -or
        [Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -cne $undefinedEnvironment) {
        throw 'INERT_REAL_UNDEFINED_NOT_RESTORED'
    }
    $realCases++
    foreach ($scope in @('MachinePolicy','UserPolicy','CurrentUser','LocalMachine')) {
        if ([string](Get-ExecutionPolicy -Scope $scope) -cne $before[$scope]) { throw 'INERT_REAL_PERSISTENT_POLICY_CHANGED' }
    }
    $realCases++
} finally {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy $before.Process -Force
    [Environment]::SetEnvironmentVariable('PSExecutionPolicyPreference',$initialEnvironment,'Process')
}
if ([string](Get-ExecutionPolicy -Scope Process) -cne $before.Process -or
    [Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -cne $initialEnvironment) {
    throw 'INERT_CHILD_ORIGINAL_PROCESS_POLICY_NOT_RESTORED'
}
Write-Output ('A750P0_V3_HOST_POLICY_REAL_INERT_CASES=' + $realCases)
'@
    [IO.File]::WriteAllText($childPath,$childSource)
    $child=New-Object Diagnostics.Process
    $child.StartInfo.FileName=(Get-Process -Id $PID).Path
    $child.StartInfo.UseShellExecute=$false
    $child.StartInfo.CreateNoWindow=$true
    $child.StartInfo.RedirectStandardOutput=$true
    $child.StartInfo.RedirectStandardError=$true
    foreach ($argument in @($childPath,$path,$testPackage,$testNonce)) {
        if ($argument.Contains('"')) { throw 'INERT_CHILD_ARGUMENT_QUOTE' }
    }
    $child.StartInfo.Arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $childPath +
        '" -HostSource "' + $path + '" -Package "' + $testPackage + '" -Nonce "' + $testNonce + '"'
    try {
        if (-not $child.Start()) { throw 'INERT_CHILD_NOT_STARTED' }
        $stdout=$child.StandardOutput.ReadToEndAsync()
        $stderr=$child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(30000)) {
            $child.Kill()
            $child.WaitForExit(3000) | Out-Null
            throw 'INERT_CHILD_TIMEOUT'
        }
        $text=$stdout.GetAwaiter().GetResult()
        $errorText=$stderr.GetAwaiter().GetResult()
        if ($child.ExitCode -ne 0 -or $text -notmatch '(?m)^A750P0_V3_HOST_POLICY_REAL_INERT_CASES=5\r?$') {
            throw ('INERT_CHILD_FAILED: ' + $errorText + ' ' + $text)
        }
        Write-Host $text.Trim()
    } finally { $child.Dispose() }
} finally {
    # Only the fresh test-owned directory is removed; its files are inert text.
    if ([IO.Directory]::Exists($testDirectory)) { [IO.Directory]::Delete($testDirectory,$true) }
}
Write-Host ('A750P0_V3_HOST_POLICY_CONSTRUCTED_CASES=' + $policyCases)

# Already-returned raw bytes must survive emergency containment without another
# Guest command. These tests use only fresh local text files and fabricated data.
foreach ($name in @('Get-A750P0V3Hash','Assert-A750P0V3NoReparse','Write-A750P0V3NewJson','Export-A750P0V3InlineTextEvidence')) {
    $definitions=@($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    },$true))
    if ($definitions.Count -ne 1) { throw 'HOST_INLINE_FUNCTION_MISSING' }
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}
$inlineRoot=Join-Path ([IO.Path]::GetTempPath()) ('cng-inline-inert-' + [guid]::NewGuid().ToString('N'))
$inlineCases=0
function Get-InertBytesHash {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') }
    finally { $sha.Dispose() }
}
function New-InertInlineRecord {
    param([string]$Nonce,[string]$Digest)
    $names=@('candidate.stdout.txt','candidate.stderr.txt','build.stdout.txt','build.stderr.txt')
    $files=@(for ($i=0; $i -lt 4; ++$i) {
        $bytes=[byte[]]@()
        if ($i -eq 0) { $bytes=[byte[]]@(0,255,254,128,13,10,65,0) }
        [pscustomobject]@{Name=$names[$i];State='Captured';ObservedBytes=[long]$bytes.Length;CapturedBytes=$bytes.Length
            CapturedSha256=(Get-InertBytesHash $bytes);ContentBase64=[Convert]::ToBase64String($bytes);Truncated=$false;Error=$null}
    })
    [pscustomobject]@{Schema='CNG_A750P0_V3_INLINE_TEXT_EVIDENCE_V1';RunNonce=$Nonce;ScopeDigest=$Digest
        PerFileLimitBytes=262144;TotalLimitBytes=1048576;TotalCapturedBytes=8;Complete=$true;Files=$files}
}
function Invoke-InertInlineCase {
    param([string]$Case)
    $caseNonce=[guid]::NewGuid().ToString('N'); $digest='D' * 64
    $stage=Join-Path $inlineRoot ('CNG-A750P0-V3-Runtime-' + $caseNonce)
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    Write-A750P0V3NewJson (Join-Path $stage 'approval-receipt.json') ([pscustomobject]@{RunNonce=$caseNonce;ScopeDigest=$digest})
    $record=New-InertInlineRecord $caseNonce $digest
    $expectedSuccess=$Case -cin @('round-trip','max-size','truncated','missing','error','not-observed')
    switch ($Case) {
        'max-size' {
            foreach ($entry in $record.Files) {
                $bytes=New-Object byte[] 262144; $bytes[0]=255; $bytes[262143]=128
                $entry.ObservedBytes=[long]$bytes.Length; $entry.CapturedBytes=$bytes.Length
                $entry.CapturedSha256=Get-InertBytesHash $bytes; $entry.ContentBase64=[Convert]::ToBase64String($bytes)
            }
            $record.TotalCapturedBytes=1048576
        }
        'truncated' {
            $bytes=New-Object byte[] 262144; $bytes[0]=255; $bytes[262143]=128
            $entry=$record.Files[0]; $entry.State='Truncated'; $entry.ObservedBytes=[long]262145
            $entry.CapturedBytes=262144; $entry.CapturedSha256=Get-InertBytesHash $bytes
            $entry.ContentBase64=[Convert]::ToBase64String($bytes); $entry.Truncated=$true
            $record.TotalCapturedBytes=262144; $record.Complete=$false
        }
        {$_ -cin @('missing','error','not-observed')} {
            $selected=@($record.Files[0])
            if ($Case -ceq 'not-observed') { $selected=@($record.Files) }
            foreach ($entry in $selected) {
                $entry.State=switch ($Case) {'missing' {'Missing'} 'error' {'Error'} 'not-observed' {'NotObserved'}}
                $entry.ObservedBytes=$null; $entry.CapturedBytes=0; $entry.CapturedSha256=$null
                $entry.ContentBase64=$null; $entry.Truncated=$false
                if ($Case -ceq 'error') { $entry.Error='INERT_CAPTURE_FAILURE'; $entry.ObservedBytes=[long]5 }
            }
            $record.TotalCapturedBytes=0; $record.Complete=$false
        }
        'wrong-schema' {$record.Schema='OTHER'}
        'wrong-nonce' {$record.RunNonce='0' * 32}
        'wrong-scope' {$record.ScopeDigest='0' * 64}
        'unknown-envelope-field' {$record | Add-Member NoteProperty Injected 'x'}
        'unknown-file-field' {$record.Files[0] | Add-Member NoteProperty Path 'C:\outside'}
        'wrong-limit' {$record.PerFileLimitBytes=262145}
        'wrong-total-limit' {$record.TotalLimitBytes=2097152}
        'duplicate-name' {$record.Files[1].Name=$record.Files[0].Name}
        'path-traversal' {$record.Files[0].Name='..\outside.txt'}
        'extra-file' {$record.Files=@($record.Files) + $record.Files[0]}
        'wrong-hash' {$record.Files[0].CapturedSha256='0' * 64}
        'malformed-base64' {$record.Files[0].ContentBase64='!' * 12}
        'whitespace-base64' {$record.Files[0].ContentBase64='AP/+gA0KQQA '}
        'wrong-count' {$record.Files[0].CapturedBytes=7}
        'oversize' {$record.Files[0].CapturedBytes=262145}
        'oversize-observed-captured' {$record.Files[0].ObservedBytes=[long]262145}
        'string-count' {$record.Files[0].CapturedBytes='8'}
        'boolean-count' {$record.Files[0].CapturedBytes=$true}
        'boolean-complete' {$record.Complete=1}
        'boolean-truncated' {$record.Files[0].Truncated='false'}
        'negative-observed' {$record.Files[0].ObservedBytes=[long]-1}
        'forged-complete' {$record.Complete=$false}
        'wrong-total' {$record.TotalCapturedBytes=9}
        'missing-with-data' {$record.Files[0].State='Missing';$record.Complete=$false}
        'error-without-message' {$record.Files[0].State='Error';$record.Complete=$false}
        'mixed-not-observed' {
            $entry=$record.Files[0];$entry.State='NotObserved';$entry.ObservedBytes=$null;$entry.CapturedBytes=0
            $entry.CapturedSha256=$null;$entry.ContentBase64=$null;$record.TotalCapturedBytes=0;$record.Complete=$false
        }
        'owner-mismatch' {[IO.File]::WriteAllText((Join-Path $stage 'approval-receipt.json'),'{"RunNonce":"wrong","ScopeDigest":"wrong"}')}
        'destination-exists' {[IO.Directory]::CreateDirectory((Join-Path $stage 'guest-inline-text')) | Out-Null}
        'reparse-stage' {
            $backing=$stage + '-backing'
            [IO.Directory]::Move($stage,$backing)
            New-Item -ItemType Junction -Path $stage -Target $backing -ErrorAction Stop | Out-Null
        }
    }
    $failed=$false; $result=$null
    try { $result=Export-A750P0V3InlineTextEvidence $record $stage $caseNonce $digest }
    catch { $failed=$true }
    if ($Case -ceq 'reparse-stage') { [IO.Directory]::Delete($stage) }
    if ($expectedSuccess -eq $failed) { throw ('HOST_INLINE_CASE_UNEXPECTED: ' + $Case) }
    if ($expectedSuccess) {
        if (-not $result.Exported -or $result.Complete -ne $record.Complete) { throw 'HOST_INLINE_COMPLETENESS_LOST' }
        $manifest=Get-Content -LiteralPath (Join-Path $result.Directory 'manifest.json') -Raw | ConvertFrom-Json
        if ($manifest.TotalCapturedBytes -ne $record.TotalCapturedBytes -or $manifest.Complete -ne $record.Complete -or
            $manifest.WriterBinariesExported -ne $false -or $manifest.GuestRecontacted -ne $false) {
            throw 'HOST_INLINE_MANIFEST_FALSE_CLAIM'
        }
        foreach ($entry in $record.Files) {
            $saved=Join-Path $result.Directory $entry.Name
            if ($entry.State -cin @('Captured','Truncated')) {
                $raw=[IO.File]::ReadAllBytes($saved)
                if ([Convert]::ToBase64String($raw) -cne $entry.ContentBase64) { throw 'HOST_INLINE_RAW_BYTES_NOT_PRESERVED' }
            } elseif (Test-Path -LiteralPath $saved) { throw 'HOST_INLINE_ABSENT_FILE_FABRICATED' }
        }
    } elseif ($Case -cne 'destination-exists' -and (Test-Path -LiteralPath (Join-Path $stage 'guest-inline-text'))) {
        throw 'HOST_INLINE_INVALID_ENVELOPE_WROTE_FILES'
    }
}
try {
    [IO.Directory]::CreateDirectory($inlineRoot) | Out-Null
    foreach ($case in @('round-trip','max-size','truncated','missing','error','not-observed',
        'wrong-schema','wrong-nonce','wrong-scope','unknown-envelope-field','unknown-file-field',
        'wrong-limit','wrong-total-limit','duplicate-name','path-traversal','extra-file','wrong-hash',
        'malformed-base64','whitespace-base64','wrong-count','oversize','oversize-observed-captured',
        'string-count','boolean-count','boolean-complete','boolean-truncated','negative-observed',
        'forged-complete','wrong-total','missing-with-data','error-without-message','mixed-not-observed',
        'owner-mismatch','destination-exists','reparse-stage')) {
        Invoke-InertInlineCase $case; $inlineCases++
    }
    $inlineCalls=@($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Export-A750P0V3InlineTextEvidence'
    },$true))
    $guestResultWrites=@($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Write-A750P0V3NewJson' -and
        $node.Extent.Text.Contains("'guest-result.json'")
    },$true))
    $containmentThrows=@($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.ThrowStatementAst] -and
        $node.Extent.Text -ceq "throw 'A750P0_V3_GUEST_CONTAINMENT_UNVERIFIED'"
    },$true))
    if ($inlineCalls.Count -ne 1 -or $guestResultWrites.Count -ne 1 -or $containmentThrows.Count -ne 1 -or
        $inlineCalls[0].Extent.StartOffset -le $guestResultWrites[0].Extent.StartOffset -or
        $inlineCalls[0].Extent.StartOffset -ge $containmentThrows[0].Extent.StartOffset) {
        throw 'HOST_INLINE_MUST_SAVE_RETURNED_BYTES_BEFORE_CONTAINMENT'
    }
    $inlineCases++
    $inlineTry=$inlineCalls[0].Parent
    while ($null -ne $inlineTry -and $inlineTry -isnot [Management.Automation.Language.TryStatementAst]) {$inlineTry=$inlineTry.Parent}
    if ($null -eq $inlineTry) { throw 'HOST_INLINE_INDEPENDENT_FAILURE_CAPTURE_MISSING' }
    function Test-InlinePersistenceFailureKeepsPrimary {
        param([string]$Statement)
        function Export-A750P0V3InlineTextEvidence { throw 'INERT_INLINE_WRITE_FAILURE' }
        $result=[pscustomobject]@{RawTextEvidence=$null};$hostStage='C:\inert';$RunNonce='a' * 32;$ScopeDigest='A' * 64
        $cleanupErrors=New-Object 'System.Collections.Generic.List[string]'
        $primaryError='ORIGINAL_GUEST_FAILURE';$rescueRequired=$true
        . ([scriptblock]::Create($Statement))
        if ($primaryError -cne 'ORIGINAL_GUEST_FAILURE' -or $rescueRequired -ne $true -or $cleanupErrors.Count -ne 1 -or
            $cleanupErrors[0] -cne 'INLINE_TEXT_EVIDENCE: INERT_INLINE_WRITE_FAILURE') {
            throw 'HOST_INLINE_FAILURE_REPLACED_PRIMARY'
        }
    }
    Test-InlinePersistenceFailureKeepsPrimary $inlineTry.Extent.Text
    $inlineCases++
    # Exercise the actual Guest capture helper and remoting serializer, not a
    # hand-built lookalike. Only temporary local files and owner records exist.
    $guestPath=Join-Path $PSScriptRoot 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
    $guestTokens=$null; $guestParseErrors=$null
    $guestAst=[Management.Automation.Language.Parser]::ParseFile($guestPath,[ref]$guestTokens,[ref]$guestParseErrors)
    if ($guestParseErrors.Count -ne 0) { throw 'HOST_INLINE_GUEST_HELPER_PARSE' }
    foreach ($name in @('Assert-V3RuntimeLocalPath','Get-V3RuntimeSha256','Get-V3RuntimeRawTextEvidence')) {
        $definitions=@($guestAst.FindAll({param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
        },$true))
        if ($definitions.Count -ne 1) { throw 'HOST_INLINE_GUEST_CAPTURE_HELPER_MISSING' }
        . ([scriptblock]::Create($definitions[0].Extent.Text))
    }
    $pairNonce=[guid]::NewGuid().ToString('N');$pairDigest='E' * 64;$pairReference='INERT_INTEROP_ONLY'
    $guestDirectory=Join-Path $inlineRoot ('CNG-A750P0-V3-Run-' + $pairNonce)
    $hostDirectory=Join-Path $inlineRoot ('CNG-A750P0-V3-Runtime-' + $pairNonce)
    [IO.Directory]::CreateDirectory($guestDirectory) | Out-Null
    [IO.Directory]::CreateDirectory($hostDirectory) | Out-Null
    $owner=[pscustomobject]@{RunNonce=$pairNonce;ScopeDigest=$pairDigest;ApprovalReference=$pairReference}
    Write-A750P0V3NewJson (Join-Path $guestDirectory 'owner.json') $owner
    Write-A750P0V3NewJson (Join-Path $hostDirectory 'approval-receipt.json') $owner
    $inertRecord=New-InertInlineRecord $pairNonce $pairDigest
    foreach ($entry in $inertRecord.Files) {
        [IO.File]::WriteAllBytes((Join-Path $guestDirectory $entry.Name),[Convert]::FromBase64String($entry.ContentBase64))
    }
    $captured=Get-V3RuntimeRawTextEvidence $guestDirectory $pairNonce $pairDigest $pairReference $true
    if (-not $captured.Complete) { throw 'HOST_INLINE_ACTUAL_GUEST_CAPTURE_INCOMPLETE' }
    $deserialized=[Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($captured,16))
    $persisted=Export-A750P0V3InlineTextEvidence $deserialized $hostDirectory $pairNonce $pairDigest
    if (-not $persisted.Exported -or -not $persisted.Complete) { throw 'HOST_INLINE_REMOTE_ROUNDTRIP_INCOMPLETE' }
    foreach ($entry in $inertRecord.Files) {
        $bytes=[IO.File]::ReadAllBytes((Join-Path $persisted.Directory $entry.Name))
        if ([Convert]::ToBase64String($bytes) -cne $entry.ContentBase64) { throw 'HOST_INLINE_REMOTE_ROUNDTRIP_RAW_BYTES_CHANGED' }
    }
    $inlineCases++

} finally {
    if ([IO.Directory]::Exists($inlineRoot)) { [IO.Directory]::Delete($inlineRoot,$true) }
}
Write-Host ('A750P0_V3_HOST_INLINE_EVIDENCE_CASES=' + $inlineCases)

Write-Host 'A750P0_V3_HOST_PURE_VALIDATORS_AND_PENDING_GATE_PASSED=True'
