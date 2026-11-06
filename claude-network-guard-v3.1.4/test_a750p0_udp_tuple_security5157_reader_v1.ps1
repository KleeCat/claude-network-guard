# Pure fixtures. The production entry is exercised only through its pre-I/O rejection gates.
param([string]$SourceRoot = $PSScriptRoot, [string]$CorePath = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$adapter = Join-Path $SourceRoot 'wfp_lab/A750P0-UDP-TUPLE-AUDIT-V1-SECURITY5157.ps1'
if (-not $CorePath) { $CorePath = Join-Path $SourceRoot 'wfp_lab/A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1' }
$tokens = $null
$parseErrors = $null
$parsed = [Management.Automation.Language.Parser]::ParseFile($adapter, [ref]$tokens, [ref]$parseErrors)
if (@($parseErrors).Count) { throw ($parseErrors | Out-String) }
foreach ($node in $parsed.EndBlock.Statements) {
    if ($node -isnot [Management.Automation.Language.FunctionDefinitionAst]) {
        throw 'UDP_TUPLE_SECURITY_TEST_DEFINITION_ONLY'
    }
}
. $adapter

$script:assertions = 0
function Assert-UdpSecurityFixture {
    param([bool]$Condition, [string]$Label)
    if (-not $Condition) { throw "UDP_TUPLE_SECURITY_TEST_$Label" }
    $script:assertions++
}
function Reject-UdpSecurityFixture {
    param([scriptblock]$Action, [string]$Marker)
    try { $null = & $Action }
    catch {
        Assert-UdpSecurityFixture ($_.Exception.Message.Contains($Marker)) "REJECT_$Marker"
        return
    }
    throw "UDP_TUPLE_SECURITY_TEST_UNEXPECTED_ACCEPT_$Marker"
}
function New-UdpSecurityFixtureWindow {
    param([DateTime]$Start, [DateTime]$End, [string]$Nonce)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    return [pscustomobject]@{
        StartFileTime = $Start.ToFileTimeUtc().ToString($culture); EndFileTime = $End.ToFileTimeUtc().ToString($culture)
        Source = 'UdpTupleV1BoundNativeActiveWindowFILETIME'; RawStdoutSha256 = 'A' * 64; Nonce = $Nonce
    }
}
function New-UdpSecurityFixtureXml {
    param([string]$Time)
    return '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>5157</EventID><TimeCreated SystemTime="' + $Time + '"/><EventRecordID>42</EventRecordID><Execution ProcessID="4"/><Channel>Security</Channel></System><EventData><Data Name="ProcessID">0x12</Data><Data Name="Application">\device\fixture.exe</Data><Data Name="Direction">%%14593</Data><Data Name="SourceAddress">::1</Data><Data Name="SourcePort">49669</Data><Data Name="DestAddress">::1</Data><Data Name="DestPort">7898</Data><Data Name="Protocol">17</Data><Data Name="FilterRTID">67501</Data><Data Name="LayerRTID">50</Data></EventData></Event>'
}
function New-UdpSecurityFixtureBackend {
    param([string[]]$Xml, [string]$Fault = '', [int]$ReadMs = 1)
    $state = @{ Now = 0L; Xml = $Xml; Index = 0; Fault = $Fault; ReadMs = $ReadMs; ReadCount = 0
        CreateCount = 0; DisposeCount = 0; RecordDisposeCount = 0; XPath = $null; Timeouts = @(); Files = @{} }
    $hash = Get-Command Get-CngUdpTupleV1SecurityHash -CommandType Function
    $backend = @{
        Now = { return $state.Now }.GetNewClosure()
        Create = {
            param($XPath)
            $state.CreateCount++; $state.Now++; $state.XPath = $XPath
            return @{ Fixture = $true }
        }.GetNewClosure()
        BatchSize = { param($Reader); return 64 }
        Read = {
            param($Reader, $Timeout)
            $state.ReadCount++; $state.Now += $state.ReadMs; $state.Timeouts += @($Timeout)
            if ($state.Fault -ceq 'SecondRead' -and $state.ReadCount -eq 2) { throw 'fabricated read failure' }
            if ($state.Index -ge $state.Xml.Count) { return $null }
            $text = $state.Xml[$state.Index]; $state.Index++
            return @{ Xml = $text }
        }.GetNewClosure()
        ToXml = { param($Record); return $Record.Xml }
        Save = {
            param($Name, [byte[]]$Bytes)
            if ($state.Files.ContainsKey($Name)) { throw 'duplicate in-memory write' }
            $state.Files[$Name] = $Bytes
            return @{ Name = $Name; Length = $Bytes.Length; Sha256 = (& $hash $Bytes); GuestReadbackVerified = $true }
        }.GetNewClosure()
        DisposeRecord = { param($Record); $state.RecordDisposeCount++ }.GetNewClosure()
        DisposeReader = { param($Reader); $state.DisposeCount++ }.GetNewClosure()
        Runtime = { return @{ Runtime = 'FABRICATED' } }
    }
    $readSaved = {
        param($Name)
        if ($state.Fault -ceq 'Export') { throw 'fabricated file read failure' }
        return ,($state.Files[$Name])
    }.GetNewClosure()
    return @{ State = $state; Backend = $backend; ReadSaved = $readSaved }
}
function Invoke-UdpSecurityFixtureCore {
    param($Module, $Fixture, $Plan, [string]$Nonce)
    $diagnostic = & $Module { param($b) Invoke-CngS5157V2Core $null $b } $Fixture.Backend
    $meta = [ordered]@{
        Schema = 'CNG_UDP_TUPLE_AUDIT_SECURITY5157_METADATA_V1'; Nonce = $Nonce
        SourceSha256 = 'A' * 64; CoreSourceSha256 = 'B' * 64; Window = $Plan.Window; Diagnostic = $diagnostic
        PostGuestGuardPassed = $true; SourcesUnchanged = $true
    }
    return Complete-CngUdpTupleV1SecurityExport $Module $meta $Fixture.Backend $Fixture.ReadSaved
}

$nonce = 'a' * 32
$start = [DateTime]::new(2026, 11, 6, 1, 10, 0, [DateTimeKind]::Utc).AddTicks(7)
$end = $start.AddMilliseconds(400).AddTicks(2)
$window = New-UdpSecurityFixtureWindow $start $end $nonce
$plan = New-CngUdpTupleV1SecurityPlan $window $nonce
Assert-UdpSecurityFixture ($plan.Window.StartUtc -ceq '2026-11-06T01:10:00.0000007Z' -and
    $plan.Window.EndUtc -ceq '2026-11-06T01:10:00.4000009Z') 'PRECISE_UTC'
$expectedQuery = "*[System[(EventID=5157) and TimeCreated[@SystemTime >= '2026-11-06T01:10:00.0000007Z' and @SystemTime <= '2026-11-06T01:10:00.4000009Z']]]"
Assert-UdpSecurityFixture ($plan.Window.XPath -ceq $expectedQuery -and $plan.Window.Channel -ceq 'Security' -and
    -not $plan.Window.ReverseDirection -and -not $plan.Window.TolerateQueryErrors) 'FIXED_QUERY'
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan $window ('b' * 32) } 'WINDOW_BINDING'
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan (New-UdpSecurityFixtureWindow $start $start $nonce) $nonce } 'WINDOW_RANGE'
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan (New-UdpSecurityFixtureWindow $end $start $nonce) $nonce } 'WINDOW_RANGE'
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan (New-UdpSecurityFixtureWindow $start ($start.AddMinutes(1).AddTicks(1)) $nonce) $nonce } 'WINDOW_RANGE'
foreach ($field in @('StartFileTime', 'EndFileTime')) {
    $copy = New-UdpSecurityFixtureWindow $start $end $nonce
    $copy.$field = '0' + $copy.$field
    Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan $copy $nonce } 'WINDOW_RANGE'
    $copy.$field = [long]$copy.$field
    Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan $copy $nonce } 'WINDOW_BINDING'
}
$copy = New-UdpSecurityFixtureWindow $start $end $nonce
$copy | Add-Member -NotePropertyName XPath -NotePropertyValue '*'
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan $copy $nonce } 'WINDOW_BINDING'
$copy = New-UdpSecurityFixtureWindow $start $end $nonce
$copy.RawStdoutSha256 = 'a' * 64
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityPlan $copy $nonce } 'WINDOW_BINDING'
Reject-UdpSecurityFixture { Invoke-CngUdpTupleV1ReadSecurity $window $nonce 'unused' 'true' $true } 'REQUIRES_CONTAINMENT_AND_RESTORATION'
Reject-UdpSecurityFixture { Invoke-CngUdpTupleV1ReadSecurity $window $nonce 'unused' $true $false } 'REQUIRES_CONTAINMENT_AND_RESTORATION'
Reject-UdpSecurityFixture { Invoke-CngUdpTupleV1ReadSecurity $window $nonce 'unused' $true $true ('A' * 64) } 'STAGE_BINDING'

$core = [IO.File]::ReadAllBytes($CorePath)
$badCore = [byte[]]$core.Clone()
$badCore[0] = $badCore[0] -bxor 1
Reject-UdpSecurityFixture { New-CngUdpTupleV1SecurityModule $badCore $plan } 'CORE_HASH'
$initialWindowFunction = Get-Command Get-CngS5157V2Window -CommandType Function -ErrorAction SilentlyContinue
$module = New-CngUdpTupleV1SecurityModule $core $plan
$second = New-CngUdpTupleV1SecurityPlan (New-UdpSecurityFixtureWindow ($start.AddSeconds(3)) ($end.AddSeconds(3)) $nonce) $nonce
$other = New-CngUdpTupleV1SecurityModule $core $second
Assert-UdpSecurityFixture ((& $module { (Get-CngS5157V2Window).XPath }) -ceq $expectedQuery) 'FIRST_MODULE_QUERY'
Assert-UdpSecurityFixture ((& $other { (Get-CngS5157V2Window).XPath }) -ceq $second.Window.XPath) 'SECOND_MODULE_QUERY'
Assert-UdpSecurityFixture ([object]::ReferenceEquals($initialWindowFunction, (Get-Command Get-CngS5157V2Window -CommandType Function -ErrorAction SilentlyContinue))) 'PRIVATE_BINDING'
Assert-UdpSecurityFixture ($null -eq (& $module { Get-Command Invoke-CngS5157V2Operation -CommandType Function -ErrorAction SilentlyContinue })) 'HISTORICAL_ENTRY_UNAVAILABLE'

$xmlStart = New-UdpSecurityFixtureXml $plan.Window.StartUtc
$xmlEnd = New-UdpSecurityFixtureXml $plan.Window.EndUtc
$oldXml = New-UdpSecurityFixtureXml '2026-11-05T03:48:48.7479678Z'
$afterXml = New-UdpSecurityFixtureXml '2026-11-06T01:10:00.4000010Z'
$badProviderXml = $xmlStart.Replace('Microsoft-Windows-Security-Auditing', 'not-security')
$utf8 = [Text.UTF8Encoding]::new($false, $true)
foreach ($invalid in @($oldXml, $afterXml, $badProviderXml, ('<!DOCTYPE Event []>' + $xmlStart))) {
    $fake = New-UdpSecurityFixtureBackend @($invalid)
    $result = Invoke-UdpSecurityFixtureCore $module $fake $plan $nonce
    Assert-UdpSecurityFixture (-not $result.Complete -and $result.Diagnostic.Malformed -and
        $null -eq $result.Diagnostic.PrimaryError -and $result.Diagnostic.Records.Count -eq 1) 'MALFORMED_RETAINED'
    Assert-UdpSecurityFixture ($result.Files.Count -eq 2 -and $result.Files[0].Name -ceq 'record-000.xml' -and
        $result.Files[0].Base64 -ceq [Convert]::ToBase64String($utf8.GetBytes($invalid))) 'MALFORMED_RAW_SAVED_FIRST'
}
$fake = New-UdpSecurityFixtureBackend @($xmlStart, $xmlEnd)
$result = Invoke-UdpSecurityFixtureCore $module $fake $plan $nonce
Assert-UdpSecurityFixture ($result.Complete -and $result.Diagnostic.Exhausted -and
    $result.Diagnostic.Settings.PerCallMaxMs -eq 2000 -and $result.Diagnostic.Settings.TotalBudgetMs -eq 3000) 'DYNAMIC_BOUNDS_COMPLETE'
Assert-UdpSecurityFixture ($fake.State.CreateCount -eq 1 -and $fake.State.ReadCount -eq 3 -and
    $fake.State.Timeouts[0] -eq 2000 -and $fake.State.XPath -ceq $expectedQuery) 'SINGLE_FIXED_QUERY'
Assert-UdpSecurityFixture ($fake.State.DisposeCount -eq 1 -and $fake.State.RecordDisposeCount -eq 2) 'DISPOSAL'
Assert-UdpSecurityFixture ($result.Files.Count -eq 3 -and $result.Files[1].Sha256 -ceq (Get-CngUdpTupleV1SecurityHash ($utf8.GetBytes($xmlEnd))) -and
    $result.Files[2].Name -ceq 'metadata.json' -and -not $result.HardDeadline -and -not $result.ProductionAuthorized) 'RAW_EXPORT'
$meta = $utf8.GetString([Convert]::FromBase64String($result.Files[2].Base64)) | ConvertFrom-Json
Assert-UdpSecurityFixture ($meta.Schema -ceq 'CNG_UDP_TUPLE_AUDIT_SECURITY5157_METADATA_V1' -and
    $meta.Window.StartFileTime -ceq $window.StartFileTime -and $meta.Window.EndFileTime -ceq $window.EndFileTime -and
    $meta.Window.RawStdoutSha256 -ceq $window.RawStdoutSha256) 'METADATA_BOUND'
$fake = New-UdpSecurityFixtureBackend @($xmlStart) 'SecondRead'
$result = Invoke-UdpSecurityFixtureCore $module $fake $plan $nonce
Assert-UdpSecurityFixture (-not $result.Complete -and $result.Diagnostic.ReadExceptionObserved -and
    $result.Diagnostic.PrimaryError.Phase -ceq 'Read' -and $result.Diagnostic.CleanupErrors.Count -eq 0 -and
    $result.Files.Count -eq 2 -and $null -eq $result.ExportError -and $fake.State.CreateCount -eq 1) 'LATER_READ_FAILURE_RAW_PREFIX'
$fake = New-UdpSecurityFixtureBackend @($xmlStart) 'Export'
$result = Invoke-UdpSecurityFixtureCore $module $fake $plan $nonce
Assert-UdpSecurityFixture (-not $result.Complete -and $result.Diagnostic.Complete -and
    $result.ExportError.Phase -ceq 'Export' -and $result.Files.Count -eq 0 -and
    $fake.State.Files.ContainsKey('record-000.xml')) 'EXPORT_FAILURE_SEPARATE'
$fake = New-UdpSecurityFixtureBackend @($xmlStart) '' 3000
$result = Invoke-UdpSecurityFixtureCore $module $fake $plan $nonce
Assert-UdpSecurityFixture (-not $result.Complete -and $result.Diagnostic.TotalBudgetExceeded -and
    -not $result.Diagnostic.Exhausted -and -not $result.Diagnostic.Settings.HardDeadline) 'SOFTWARE_BUDGET_OVERRUN'

Write-Output "UDP_TUPLE_V1_SECURITY_READER_PURE_ASSERTIONS=$script:assertions"
