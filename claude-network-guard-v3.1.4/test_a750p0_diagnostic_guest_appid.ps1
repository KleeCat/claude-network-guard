# Pure fixtures: AST extraction, request validation, bounded failure retention,
# and C# compilation only. No VM or AppID/native API is invoked here.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$source=[IO.File]::ReadAllText((Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-GUEST-APPID.ps1'),[Text.Encoding]::UTF8)
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if (@($errors).Count -ne 0) { throw 'APPID_TEST_PARSE_FAILURE' }
$definitions=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
if ($definitions.Count -ne 9) { throw 'APPID_TEST_FUNCTION_SET' }
foreach($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
$cases=0
function Assert-Equal { param($Actual,$Expected);if ($Actual -cne $Expected) {throw ('APPID_TEST_MISMATCH:'+[string]$Actual+':'+[string]$Expected)};$script:cases++ }
function Assert-True { param([bool]$Value);if (-not $Value) {throw 'APPID_TEST_ASSERTION'};$script:cases++ }
function Assert-Reject {
    param([scriptblock]$Action,[string]$Expected)
    try {& $Action;throw 'APPID_TEST_UNEXPECTED_ACCEPTANCE'}
    catch {if ($_.Exception.Message -cne $Expected) {throw}}
    $script:cases++
}
function Convert-FixtureJson {param($Value);return ($Value|ConvertTo-Json -Depth 8 -Compress)}
function Read-FixtureRequest {
    param($Value)
    $json=Convert-FixtureJson $Value
    return Convert-AppIdRequest $json (Get-AppIdSha256 ([Text.Encoding]::UTF8.GetBytes($json))) 'C:\Users\Fixture\AppData\Local'
}
$nonce='a'*32
$request=@{Schema='CNG_A750P0_DIAGNOSTIC_APPID_REQUEST_V1';RunNonce=$nonce
    ExportManifestSha256='A'*64;StaticReviewSha256='B'*64;SourceReviewSha256='C'*64;Probes=@()}
foreach($role in @('Target','NonTarget')) {
    $request.Probes+=@{Role=$role;Path=('C:\Users\Fixture\AppData\Local\CNG-A750P0-Diagnostic-Preparation-'+$nonce+'\build\CNG-LabProbe-Diagnostic-V2-'+$role+'.exe')
        Bytes=4096;Sha256=$(if ($role -ceq 'Target') {'D'*64}else{'E'*64})}
}
Assert-Equal (Read-FixtureRequest $request).Probes.Count 2
Assert-Equal (Get-AppIdSha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
Assert-Reject {Convert-AppIdRequest '{}' ('A'*64) 'C:\Users\Fixture\AppData\Local'} 'APPID_REQUEST_RAW_HASH_OR_SIZE'
Assert-Reject {Convert-AppIdRequest ('x'*16385) ('A'*64) 'C:\Users\Fixture\AppData\Local'} 'APPID_REQUEST_RAW_HASH_OR_SIZE'
Assert-Reject {Convert-AppIdRequest '{}' ('a'*64) 'C:\Users\Fixture\AppData\Local'} 'APPID_REQUEST_RAW_HASH_OR_SIZE'
foreach($key in @('ExportManifestSha256','StaticReviewSha256','SourceReviewSha256')) {
    $invalid=($request|ConvertTo-Json -Depth 8)|ConvertFrom-Json
    $invalid.$key='a'*64
    Assert-Reject {Read-FixtureRequest $invalid} 'APPID_REQUEST_BINDING'
}
foreach($change in @(@('Role','Endpoint'),@('Path','C:\Elsewhere\tool.exe'),@('Bytes',$true),@('Bytes',0),@('Bytes',2097153),@('Bytes',4096.5),@('Sha256',('d'*64)))) {
    $invalid=($request|ConvertTo-Json -Depth 8)|ConvertFrom-Json
    $invalid.Probes[0].($change[0])=$change[1]
    Assert-Reject {Read-FixtureRequest $invalid} 'APPID_REQUEST_PROBE'
}
$invalid=($request|ConvertTo-Json -Depth 8)|ConvertFrom-Json
$invalid.Probes[0]|Add-Member NoteProperty Extra 'unexpected'
Assert-Reject {Read-FixtureRequest $invalid} 'APPID_EXACT_PROPERTY_SET'
$invalid=($request|ConvertTo-Json -Depth 8)|ConvertFrom-Json
$invalid.Probes[1].Sha256=$invalid.Probes[0].Sha256
Assert-Reject {Read-FixtureRequest $invalid} 'APPID_REQUEST_DISTINCT_PROBES'
foreach($path in @('D:\file','\\server\share\file','\\?\C:\file','C:\file:ads','C:\cat%name','C:\cat!name','C:\cat&name','C:\trailing.\file','C:\..\file','C:\a/b',"C:\cat`nname")) {
    Assert-Reject {Assert-AppIdPath $path} 'APPID_LOCAL_CANONICAL_PATH_REQUIRED'
}
# A rejected raw request cannot reach the OS, owner files, native compilation,
# API or a tool. Invoke only the failure branch with trap functions installed.
$failure=& {
    function Assert-AppIdGuest {throw 'APPID_TEST_UNEXPECTED_OS_QUERY'}
    function Assert-AppIdOwner {throw 'APPID_TEST_UNEXPECTED_FILE_QUERY'}
    function Initialize-AppIdNative {throw 'APPID_TEST_UNEXPECTED_NATIVE_INIT'}
    Invoke-DiagnosticGuestAppId '{}' ('A'*64)
}
Assert-Equal $failure.PrimaryError 'APPID_REQUEST_RAW_HASH_OR_SIZE'
Assert-True (-not $failure.Success -and -not $failure.GuestGuardsPassed)
Assert-Equal $failure.Probes.Count 0
Assert-Equal $failure.ApplicationIdQueryCount 0
Assert-Equal $failure.WfpEngineOpenCount 0
Assert-Equal $failure.WfpChangeCount 0
Assert-Equal $failure.ToolExecutionCount 0
Assert-True (-not $failure.ProductionAuthorized)
# Compile managed declarations only; do not call Get or any P/Invoke method.
Initialize-AppIdNative
Assert-True ($null -ne ('Cng.DiagnosticAppId.ReadOnly' -as [type]))
foreach($marker in @('FwpmGetAppIdFromFileName0','FwpmFreeMemory0','blob.Size>8192','new byte[blob.Size]',
    '[IO.FileShare]::Read','APPID_PROBE_FILE_CHANGED_BEFORE_QUERY','APPID_PROBE_FILE_CHANGED_AFTER_QUERY',
    'Assert-AppIdOwner $directory $request.RunNonce $sid','APPID_RESULT_BOUND_EXCEEDED')) {Assert-True $source.Contains($marker)}
foreach($forbidden in @('FwpmEngineOpen','FwpmFilterAdd','FwpmTransaction','Start-Process','Invoke-Command','Set-VM','auditpol','Get-NetTCPConnection','Get-NetUDPEndpoint')) {
    Assert-True (-not $source.Contains($forbidden))
}
Assert-True ($source.IndexOf('$pins.Add($pin)') -lt $source.IndexOf('[Cng.DiagnosticAppId.ReadOnly]::Get($probe.Path)'))
Write-Output ('APPID_READONLY_PURE_FIXTURES_PASSED='+$cases)
