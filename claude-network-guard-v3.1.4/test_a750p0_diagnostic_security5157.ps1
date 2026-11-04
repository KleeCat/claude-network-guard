# Constructed XML and injected readers only. No Windows log, VM or audit access.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$driver=Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1'
$raw=[IO.File]::ReadAllText($driver,[Text.Encoding]::UTF8)
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($raw,[ref]$tokens,[ref]$parseErrors)
if(@($parseErrors).Count){throw 'SECURITY5157_TEST_SOURCE_PARSE'}
foreach($definition in @($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst]},$true))) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
$cases=0
function Check {param([bool]$Value,[string]$Label='');if(-not $Value){throw ('SECURITY5157_TEST_ASSERT:'+ $Label)};$script:cases++}
function Equal {param($Actual,$Expected);if($Actual -cne $Expected){throw ('SECURITY5157_TEST_MISMATCH:'+ [string]$Actual+':'+[string]$Expected)};$script:cases++}
function Reject {param([scriptblock]$Action,[string]$Message);try{& $Action;throw 'SECURITY5157_TEST_ACCEPTED'}catch{if($_.Exception.Message -cne $Message){throw}};$script:cases++}
function Make-Xml {
    param([string]$Process='0x1234',[string]$Time='2026-11-04T11:36:10.1234567Z',[string]$Extra='')
    return @"
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>
<EventID>5157</EventID><TimeCreated SystemTime="$Time"/><EventRecordID>304390</EventRecordID>
<Execution ProcessID="4" ThreadID="4520"/><Channel>Security</Channel></System><EventData>
<Data Name="ProcessID">$Process</Data><Data Name="Application">\device\harddiskvolume2\fixture.exe</Data>
<Data Name="Direction">%%14593</Data><Data Name="SourceAddress">127.0.0.1</Data><Data Name="SourcePort">49669</Data>
<Data Name="DestAddress">127.0.0.1</Data><Data Name="DestPort">7898</Data><Data Name="Protocol">17</Data>
<Data Name="FilterRTID">67501</Data><Data Name="LayerRTID">48</Data>$Extra</EventData></Event>
"@
}
$start=[DateTime]::Parse('2026-11-04T11:36:09Z',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal).ToFileTimeUtc().ToString()
$end=([long]$start+30000000L).ToString()
$valid=Make-Xml
$parsed=ConvertFrom-Security5157Xml $valid
Check ($parsed.SchemaValid -and -not $parsed.Malformed)
Equal $parsed.Fields.ProcessID.Parsed 4660
Equal $parsed.Fields.ProcessID.Raw '0x1234'
Equal $parsed.Fields.ProcessID.Format 'HEXADECIMAL'
Equal $parsed.ProcessIdSource 'EventData.ProcessID'
Check (-not $parsed.SystemExecutionProcessIdUsed)
Equal $parsed.Fields.SourcePort.Parsed 49669
Equal $parsed.Fields.DestPort.Parsed 7898
Equal $parsed.Fields.Protocol.Parsed 17
Equal $parsed.Fields.FilterRTID.Parsed 67501
Equal $parsed.Fields.LayerRTID.Parsed 48
Equal $parsed.TimeCreated.Raw '2026-11-04T11:36:10.1234567Z'
Equal $parsed.EventRecordID.Parsed 304390
foreach($name in @('ProcessID','Application','Direction','SourceAddress','SourcePort','DestAddress','DestPort','Protocol','FilterRTID','LayerRTID')) {
    Check ($parsed.Fields[$name].Available -and $parsed.Fields[$name].Valid) $name
    $missing=$valid -replace ('<Data Name="'+$name+'">[^<]*</Data>'),' '
    $value=ConvertFrom-Security5157Xml $missing
    Check ($value.SchemaValid -and -not $value.Malformed -and -not $value.Fields[$name].Available) ('missing '+$name)
    $duplicate=$valid.Replace('</EventData>',('<Data Name="'+$name+'">1</Data></EventData>'))
    $value=ConvertFrom-Security5157Xml $duplicate
    Check ($value.Malformed -and -not $value.Fields[$name].Available) ('duplicate '+$name)
}
# Reorder named fields: never infer a PID or port from an ordinal position.
$reordered=$valid.Replace('<Data Name="ProcessID">0x1234</Data>','').Replace('</EventData>','<Data Name="ProcessID">4660</Data></EventData>')
$value=ConvertFrom-Security5157Xml $reordered
Check ($value.SchemaValid -and -not $value.Malformed)
Equal $value.Fields.ProcessID.Parsed 4660
Equal $value.Fields.SourcePort.Parsed 49669
Equal $value.Fields.ProcessID.Format 'DECIMAL'
foreach($pidText in @('0','4294967295','0xFFFFFFFF','0Xffffffff')) {
    $value=ConvertFrom-Security5157Xml (Make-Xml $pidText)
    Check ($value.Fields.ProcessID.Available -and $value.Fields.ProcessID.Valid) $pidText
}
foreach($pidText in @('-1','4294967296','0x100000000','1234x',' 4660','+4660','0x','01','1.0')) {
    $value=ConvertFrom-Security5157Xml (Make-Xml $pidText)
    Check ($value.Fields.ProcessID.Available -and -not $value.Fields.ProcessID.Valid -and $value.Malformed) $pidText
}
foreach($change in @(@('SourcePort','65536'),@('DestPort','-1'),@('Protocol','256'),@('FilterRTID','18446744073709551616'),
    @('LayerRTID','1.0'),@('Direction','Outbound'),@('SourceAddress','bad address'),@('DestAddress','999.999.999.999'))) {
    $xml=$valid -replace ('(<Data Name="'+$change[0]+'">)[^<]*(</Data>)'),('${1}'+$change[1]+'${2}')
    $value=ConvertFrom-Security5157Xml $xml
    Check ($value.Malformed -and -not $value.Fields[$change[0]].Valid) ('invalid '+$change[0])
}
$value=ConvertFrom-Security5157Xml ($valid.Replace('127.0.0.1','::1'))
Check ($value.Fields.SourceAddress.Valid -and $value.Fields.DestAddress.Valid)
Equal $value.Fields.SourceAddress.Parsed '::1'
foreach($stamp in @('2026-11-04T11:36:10Z','2026-11-04T11:36:10.1Z','2026-11-04T11:36:10.123456700Z')) {
    $value=ConvertFrom-Security5157Xml (Make-Xml '1' $stamp)
    Check ($value.TimeCreated.Available -and $value.TimeCreated.Valid) $stamp
}
foreach($stamp in @('2026-11-04T11:36:10.123456701Z','2026-11-04T11:36:10+00:00','2026-13-04T11:36:10Z','bad','2026-11-04T11:36:10.1234567890Z')) {
    $value=ConvertFrom-Security5157Xml (Make-Xml '1' $stamp)
    Check ($value.TimeCreated.Available -and -not $value.TimeCreated.Valid -and $value.Malformed) $stamp
}
foreach($xml in @($valid.Replace('<EventID>5157</EventID>','<EventID>5156</EventID>'),
    $valid.Replace('Microsoft-Windows-Security-Auditing','WrongProvider'),$valid.Replace('{54849625-5478-4994-A5BA-3E3B0328C30D}','{00000000-0000-0000-0000-000000000000}'),
    $valid.Replace('<Channel>Security</Channel>','<Channel>System</Channel>'),
    $valid.Replace('http://schemas.microsoft.com/win/2004/08/events/event','wrong:namespace'),'<Event>',
    '<!DOCTYPE Event [<!ENTITY x "unwanted">]><Event>&x;</Event>')) {
    $value=ConvertFrom-Security5157Xml $xml
    Check ($value.Malformed -and -not $value.SchemaValid) 'wrong XML identity or prohibited syntax'
}
foreach($change in @('<TimeCreated SystemTime="2026-11-04T11:36:10.1234567Z"/>','<EventRecordID>304390</EventRecordID>')) {
    $value=ConvertFrom-Security5157Xml ($valid.Replace($change,$change+$change))
    Check $value.Malformed 'duplicate system field'
}
$value=ConvertFrom-Security5157Xml ($valid.Replace('<Data Name="ProcessID">0x1234</Data>',''))
Check (-not $value.Fields.ProcessID.Available) 'System Execution PID is never fallback'
$window=New-Security5157Window $start $end
Equal $window.StartUtc '2026-11-04T11:36:09.0000000Z'
Check ($window.XPath.Contains('EventID=5157') -and $window.XPath.Contains($window.StartUtc) -and $window.XPath.Contains($window.EndUtc))
Equal (New-Security5157Window $start ([long]$start+600000000L).ToString()).EndFileTime ([long]$start+600000000L)
foreach($pair in @(@('0',$end),@('-1',$end),@($start,([long]$start-1).ToString()),@($start,([long]$start+600000001L).ToString()),
    @('True',$end),@($start,'9223372036854775807'),@('18446744073709551616',$end))) {
    Reject {New-Security5157Window $pair[0] $pair[1]} 'SECURITY5157_WINDOW_ARGUMENTS'
}
Equal (Get-Security5157Sha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
$record=New-Security5157RawRecord $valid
Check ($record.RawComplete -and -not $record.RawTruncated)
Equal $record.RawXml $valid
Equal $record.RawBytes ([Text.Encoding]::UTF8.GetByteCount($valid))
Equal $record.RawSha256 (Get-Security5157Sha256 ([Text.Encoding]::UTF8.GetBytes($valid)))
$oversize=$valid+(([string][char]0x732B)*20000)
$record=New-Security5157RawRecord $oversize
Check ($record.RawTruncated -and -not $record.RawComplete -and $null -eq $record.RawSha256 -and $null -eq $record.Parsed)
Check ($record.CapturedBytes -le 32768)
Equal $record.CapturedSha256 (Get-Security5157Sha256 ([Text.Encoding]::UTF8.GetBytes($record.RawXml)))
$record=New-Security5157RawRecord $valid 20
Check ($record.RawTruncated -and $record.CapturedBytes -le 20)

function New-FakeBackend {
    param([object[]]$Items=@(),[int]$ReadMs=1,[string]$Failure='')
    $state=@{Items=$Items;Index=0;Now=0L;ReadMs=$ReadMs;Failure=$Failure;ReadTimeouts=@();RecordDisposes=0;ReaderDisposes=0;XPath=$null}
    $backend=@{
        Now={if($state.Failure -ceq 'clock'){$state.Now=-1L};return $state.Now}.GetNewClosure()
        Create={param($XPath);$state.XPath=$XPath;$state.Now++;if($state.Failure -ceq 'create'){throw 'create failure'};return @{Fake=$true}}.GetNewClosure()
        Read={param($Reader,[int]$Timeout);$state.ReadTimeouts+=@($Timeout);$state.Now+=$state.ReadMs
            if($state.Failure -ceq 'read'){throw 'read failure'}
            if($state.Index -ge $state.Items.Count){return $null};$item=$state.Items[$state.Index];$state.Index++;return @{Xml=$item}
        }.GetNewClosure()
        ToXml={param($Record);$state.Now++;if($state.Failure -ceq 'xml'){throw 'xml failure'};return $Record.Xml}.GetNewClosure()
        DisposeRecord={param($Record);$state.RecordDisposes++;$state.Now++;if($state.Failure -ceq 'record dispose'){throw 'record dispose failure'}}.GetNewClosure()
        DisposeReader={param($Reader);$state.ReaderDisposes++;$state.Now++;if($state.Failure -ceq 'reader dispose'){throw 'reader dispose failure'}}.GetNewClosure()
    }
    return @{State=$state;Backend=$backend}
}
$fake=New-FakeBackend @($valid)
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.Complete -and $result.Exhausted -and -not $result.TimedOut -and -not $result.Truncated)
Equal $result.Records.Count 1
Equal $result.Records[0].RawXml $valid
Check $result.Records[0].WindowMatches
Equal $result.Records[0].Parsed.Fields.ProcessID.Parsed 4660
Equal $fake.State.RecordDisposes 1
Equal $fake.State.ReaderDisposes 1
Check (@($fake.State.ReadTimeouts | Where-Object {$_ -gt 250 -or $_ -le 0}).Count -eq 0)
Check (-not $result.NoBlockProved -and -not $result.ProcessIdentityProved -and -not $result.ProductionAuthorized -and -not $result.AuditPolicyChanged)
$fake=New-FakeBackend
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.Complete -and $result.Exhausted -and $result.Records.Count -eq 0 -and -not $result.NoBlockProved)
foreach($failure in @('create','read','xml','clock','record dispose','reader dispose')) {
    $fake=New-FakeBackend @($valid) 1 $failure
    $result=Invoke-Security5157ReadCore $start $end $fake.Backend
    Check (-not $result.Complete) $failure
    if($failure -cnotin @('create','clock')){Equal $fake.State.ReaderDisposes 1}
    if($failure -cin @('xml','record dispose','reader dispose')){Equal $fake.State.RecordDisposes 1}
    if($failure -cin @('record dispose','reader dispose')) {
        Equal $result.Records.Count 1
        Equal $result.Records[0].RawXml $valid
        Check ($result.CleanupErrors.Count -gt 0)
    } else {Check ($null -ne $result.PrimaryError)}
}
$fake=New-FakeBackend (@($valid)*64)
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.Truncated -and -not $result.Exhausted -and -not $result.Complete)
Equal $result.Records.Count 64
Equal $fake.State.RecordDisposes 64
$fake=New-FakeBackend (@($valid)*20) 250
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.TimedOut -and -not $result.Complete -and $result.Records.Count -gt 0)
Equal $fake.State.ReaderDisposes 1
Check (@($fake.State.ReadTimeouts | Where-Object {$_ -gt 250 -or $_ -le 0}).Count -eq 0)
$padding=Make-Xml '1' '2026-11-04T11:36:10Z' ('<Data Name="Padding">'+('x'*24000)+'</Data>')
$fake=New-FakeBackend (@($padding)*64)
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.Truncated -and -not $result.Complete -and $result.CapturedBytes -le 524288)
Check ($result.Records.Count -lt 64 -and $result.Records[-1].RawTruncated)
$fake=New-FakeBackend @($oversize)
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.Truncated -and -not $result.Complete -and $result.Records[0].RawTruncated)
Equal $fake.State.RecordDisposes 1
$fake=New-FakeBackend @((Make-Xml '1' '2026-11-04T11:37:10Z'))
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.Malformed -and -not $result.Complete -and -not $result.Records[0].WindowMatches)
Equal $result.Records[0].RawXml (Make-Xml '1' '2026-11-04T11:37:10Z')
# An expired empty return is not evidence of exhausted enumeration.
$fake=New-FakeBackend @() 3000
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check ($result.TimedOut -and -not $result.Exhausted -and -not $result.Complete)
# Preserve earlier XML if a later read fails, and preserve both dispose errors.
$fake=New-FakeBackend @($valid,$valid)
$state=$fake.State
$fake.Backend.Read={param($Reader,[int]$Timeout)
    if($state.Index -ge 1){throw 'later read failure'}
    $state.Index++;$state.Now++;return @{Xml=$state.Items[0]}
}.GetNewClosure()
$fake.Backend.DisposeReader={param($Reader);$state.ReaderDisposes++;throw 'reader cleanup failure'}.GetNewClosure()
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Equal $result.PrimaryError 'later read failure'
Equal $result.Records.Count 1
Equal $result.Records[0].RawXml $valid
Check (-not $result.Complete -and $result.CleanupErrors.Count -eq 1)
$fake=New-FakeBackend @($valid) 1 'record dispose'
$state=$fake.State
$fake.Backend.DisposeReader={param($Reader);$state.ReaderDisposes++;throw 'reader cleanup failure'}.GetNewClosure()
$result=Invoke-Security5157ReadCore $start $end $fake.Backend
Check (-not $result.Complete -and $result.CleanupErrors.Count -eq 2)
Equal $result.Records[0].RawXml $valid
# Native operations without a cancellable timeout can overrun: never report a
# timely complete read after construction, XML formatting or disposal overrun.
foreach($operation in @('create','xml','dispose')) {
    $fake=New-FakeBackend @($valid);$state=$fake.State
    if($operation -ceq 'create'){$fake.Backend.Create={param($XPath);$state.Now=3001L;return @{Fake=$true}}.GetNewClosure()}
    elseif($operation -ceq 'xml'){$fake.Backend.ToXml={param($Record);$state.Now=3001L;return $Record.Xml}.GetNewClosure()}
    else{$fake.Backend.DisposeReader={param($Reader);$state.Now=3001L;$state.ReaderDisposes++}.GetNewClosure()}
    $result=Invoke-Security5157ReadCore $start $end $fake.Backend
    Check ($result.TimedOut -and -not $result.Complete) ('overrun '+$operation)
}
# Exact Guest gates are pure values here, never actual CIM/adapter calls.
$facts=@{Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG';Build='26300';PhysicalNICs=0;IsAdministrator=$true;TimeZone='China Standard Time'}
Assert-Security5157GuestFacts $facts;$cases++
foreach($mutation in @(@('Manufacturer','Other'),@('Model','Host'),@('ComputerName','HOST'),@('Build','26100'),@('PhysicalNICs',1),@('IsAdministrator',$false),@('TimeZone','UTC'))) {
    $bad=$facts.Clone();$bad[$mutation[0]]=$mutation[1]
    Reject {Assert-Security5157GuestFacts $bad} 'SECURITY5157_NOT_EXACT_OFFLINE_GUEST'
}
& {
    $wrapperFake=New-FakeBackend @($valid)
    function Get-Security5157GuestFacts {return $facts.Clone()}
    function New-Security5157NativeBackend {return $wrapperFake.Backend}
    $result=Invoke-ExistingSecurity5157Read $start $end
    Check ($result.Complete -and $result.PostGuestGuardPassed)
    Equal $result.GuardBefore.ComputerName 'DESKTOP-PKUS0NG'
    Equal $result.GuardAfter.PhysicalNICs 0
}
& {
    $wrapperFake=New-FakeBackend @($valid)
    # Hashtable counter preserves caller-owned state across both pure guards.
    $counter=@{Count=0}
    function Get-Security5157GuestFacts {$counter.Count++;$copy=$facts.Clone();if($counter.Count -gt 1){$copy.PhysicalNICs=1};return $copy}
    function New-Security5157NativeBackend {return $wrapperFake.Backend}
    $result=Invoke-ExistingSecurity5157Read $start $end
    Check (-not $result.Complete -and -not $result.PostGuestGuardPassed -and $result.CleanupErrors.Count -eq 1)
    Equal $result.Records[0].RawXml $valid
}
# Invalid windows reject before any possible OS access.
& {function Get-Security5157GuestFacts {throw 'UNEXPECTED_GUEST_QUERY'}
    Reject {Invoke-ExistingSecurity5157Read 'bad' $end} 'SECURITY5157_WINDOW_ARGUMENTS'}
# Dot-source entry body cannot read logs, including when supplied the switch.
& {
    function Get-CimInstance {throw 'UNEXPECTED_OS_QUERY'}
    function Get-NetAdapter {throw 'UNEXPECTED_OS_QUERY'}
    . $driver -ReadExisting -StartFileTime $start -EndFileTime $end
    $script:cases++
}
Write-Host ('A750P0_SECURITY5157_CONSTRUCTED_CHECKS='+$cases)
Write-Host 'A750P0_SECURITY5157_REAL_EVENT_LOG_READ=False'
Write-Host 'A750P0_SECURITY5157_AUDIT_POLICY_CHANGED=False'
Write-Host 'A750P0_SECURITY5157_VM_ACCESSED=False'
