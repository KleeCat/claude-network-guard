# Pure injected backend and AST parser only. No real event, VM or policy API.
param([string]$SourceRoot='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=$SourceRoot;if(-not $root){$root=Split-Path -Parent $MyInvocation.MyCommand.Path}
$source=Join-Path $root 'wfp_lab\A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1'
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$parseErrors)
if(@($parseErrors).Count){throw ($parseErrors | Out-String)}
# Import definitions only; Windows backend and top-level operation are never invoked.
foreach($definition in @($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
$script:cases=0
function Check {param([bool]$Value,[string]$Label='');if(-not $Value){if($null -ne (Get-Variable result -ErrorAction SilentlyContinue)){Write-Host ($result | ConvertTo-Json -Depth 12 -Compress)};throw ('V2_TEST_ASSERT:'+ $Label+':line='+$MyInvocation.ScriptLineNumber)};$script:cases++}
function Equal {param($Actual,$Expected,[string]$Label='');if($Actual -cne $Expected){throw ('V2_TEST_EQUAL:'+ $Label+':'+[string]$Actual+':'+[string]$Expected)};$script:cases++}
function Reject {param([scriptblock]$Action,[string]$Contains='');$failed=$false;try{$null=& $Action}catch{$failed=$true;if($Contains -and $_.Exception.Message -notlike ('*'+$Contains+'*')){throw}};if(-not $failed){throw ('V2_TEST_UNEXPECTED_ACCEPT:'+ $Action.ToString())};$script:cases++}
function Make-Xml {
    param([string]$Time='2026-11-05T03:48:48.7479678Z',[string]$Extra='')
    return '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>5157</EventID><TimeCreated SystemTime="'+$Time+'"/><EventRecordID>123</EventRecordID><Execution ProcessID="4"/><Channel>Security</Channel></System><EventData><Data Name="ProcessID">0x1234</Data><Data Name="Application">\device\fixture.exe</Data><Data Name="Direction">%%14593</Data><Data Name="SourceAddress">127.0.0.1</Data><Data Name="SourcePort">49669</Data><Data Name="DestAddress">127.0.0.1</Data><Data Name="DestPort">7898</Data><Data Name="Protocol">6</Data><Data Name="FilterRTID">67501</Data><Data Name="LayerRTID">48</Data>'+$Extra+'</EventData></Event>'
}
$hash='A'*64;$nonce='a'*32
$requestJson='{"Schema":"CNG_SECURITY5157_READER_REQUEST_V2","Operation":"READ_EXACT_037_WINDOW_ONCE","Nonce":"'+$nonce+'","SourceSha256":"'+$hash+'","StartFileTime":"134383241287479678","EndFileTime":"134383241289915855","StageDirectory":"C:\\CDKTemp\\CNG-Security5157-Reader-V2-'+$nonce+'","ExpectedGuestSid":"S-1-5-21-3004590264-1843702673-2202981626-1001"}'
$request=ConvertFrom-CngS5157V2Request $requestJson $hash
Equal $request.Nonce $nonce
Equal (Get-CngS5157V2Window).StartUtc '2026-11-05T03:48:48.7479678Z'
Equal (Get-CngS5157V2Window).EndUtc '2026-11-05T03:48:48.9915855Z'
foreach($bad in @($requestJson.Replace('134383241287479678','134383241287479679'),$requestJson.Replace('"134383241287479678"','134383241287479678'),
    $requestJson.Replace('"134383241287479678"','true'),$requestJson.Replace('134383241289915855','18446744073709551616'),
    $requestJson.Replace('134383241287479678','134383241287479680'),$requestJson.Replace('READ_EXACT_037_WINDOW_ONCE','READ_ALL'),
    $requestJson.Replace('"Schema":','"schema":'),$requestJson.Replace('}',',"Unknown":"x"}'),$requestJson.Replace('}',',"Nonce":"'+$nonce+'"}'),
    $requestJson.Replace('}',',}'),($requestJson+'x'),$requestJson.Replace('C:\\CDKTemp','C:\\Other'),'{"Schema":null}',(' '*8193))) {
    Reject {ConvertFrom-CngS5157V2Request $bad $hash}
}
Reject {ConvertFrom-CngS5157V2Request $requestJson ('B'*64)}
$xml=Make-Xml;$bytes=(Get-CngS5157V2Utf8).GetBytes($xml)
Equal (Test-CngS5157V2Xml $bytes).Count 0
Equal (Test-CngS5157V2Xml ((Get-CngS5157V2Utf8).GetBytes((Make-Xml '2026-11-05T03:48:48.9915855Z')))).Count 0
foreach($badXml in @((Make-Xml '2026-11-05T03:48:48.7479677Z'),(Make-Xml '2026-11-05T03:48:48.9915856Z'),
    (Make-Xml '2026-11-05T03:48:48.747967801Z'),$xml.Replace('<Channel>Security','<Channel>System'),$xml.Replace('EventID>5157','EventID>5156'),
    $xml.Replace('Microsoft-Windows-Security-Auditing','Wrong'),$xml.Replace('54849625','00000000'),
    $xml.Replace('</EventData>','<Data Name="ProcessID">4</Data></EventData>'),
    $xml.Replace('<EventRecordID>123</EventRecordID>','<EventRecordID>123</EventRecordID><EventRecordID>124</EventRecordID>'),
    $xml.Replace('<Execution ProcessID="4"/>','<Execution ProcessID="4"/><Execution ProcessID="5"/>'),
    $xml.Replace('>49669<','>65536<'),$xml.Replace('>6<','>256<'),$xml.Replace('>0x1234<','>4294967296<'),
    $xml.Replace('>67501<','>18446744073709551616<'),$xml.Replace('>%%14593<','>Outbound<'),
    ('<!DOCTYPE Event [<!ENTITY x "x">]>'+$xml),'<Event>',($xml+('x'*32768)))) {
    Check ((Test-CngS5157V2Xml ((Get-CngS5157V2Utf8).GetBytes($badXml))).Count -gt 0) 'malformed XML'
}
Check ((Test-CngS5157V2Xml ([byte[]]@(255,254,1))).Count -gt 0) 'encoding'
$emoji=[char]::ConvertFromUtf32(0x1F431)
foreach($cap in 0..12) {
    $capture=New-CngS5157V2Capture ('a'+$emoji+'b'+$emoji+'c') $cap
    Check ($capture.Bytes.Length -le $cap) 'scalar byte cap'
    $null=(Get-CngS5157V2Utf8).GetString($capture.Bytes);$script:cases++
}
Reject {New-CngS5157V2Capture ([string][char]0xD800) 10}
function New-Fake {
    param([object[]]$Items=@(),[string]$Fail='',[string]$Overrun='',[int]$ReadMs=1)
    $s=@{Now=0L;Items=$Items;Index=0;Fail=$Fail;Overrun=$Overrun;ReadMs=$ReadMs;Timeouts=@();Files=@{};Creates=0;Reads=0;RecordDisposes=0;ReaderDisposes=0;Saved=0;XPath=$null}
    $hashCommand=Get-Command Get-CngS5157V2Hash -CommandType Function
    $b=@{
        Now={return $s.Now}.GetNewClosure()
        Runtime={return [ordered]@{PowerShellVersion='FAKE';ClrVersion='FAKE';EventLogReaderAssembly='FAKE';EventLogReaderAssemblyVersion='FAKE'}}
        Create={param($XPath);$s.Creates++;$s.XPath=$XPath;$s.Now++;if($s.Fail -ceq 'Create'){throw 'create failure'};if($s.Overrun -ceq 'Create'){$s.Now=3001L};return @{Fake=$true}}.GetNewClosure()
        BatchSize={param($Reader);$s.Now++;if($s.Fail -ceq 'BatchSize'){throw 'batch failure'};if($s.Overrun -ceq 'BatchSize'){$s.Now=3001L};return 64}.GetNewClosure()
        Read={param($Reader,$Timeout);$s.Reads++;$s.Timeouts+=@($Timeout);$s.Now+=$s.ReadMs
            if($s.Fail -ceq 'Read' -or ($s.Fail -ceq 'LaterRead' -and $s.Reads -ge 2)){throw (New-Object InvalidOperationException('read timeout message only'))}
            if($s.Overrun -ceq 'Read'){$s.Now=3001L}
            if($s.Index -ge $s.Items.Count){return $null};$item=$s.Items[$s.Index];$s.Index++;return @{Xml=$item}
        }.GetNewClosure()
        ToXml={param($Record);$s.Now++;if($s.Fail -ceq 'ToXml'){throw 'xml failure'};if($s.Overrun -ceq 'ToXml'){$s.Now=3001L};return $Record.Xml}.GetNewClosure()
        Save={param($Name,[byte[]]$Bytes);$s.Saved++;$s.Now++;if($s.Fail -ceq 'Save'){throw 'file failure'};if($s.Overrun -ceq 'Save'){$s.Now=3001L};$s.Files[$Name]=$Bytes
            return @{Name=$Name;Length=$Bytes.Length;Sha256=(& $hashCommand $Bytes);GuestReadbackVerified=$true}
        }.GetNewClosure()
        DisposeRecord={param($Record);$s.RecordDisposes++;$s.Now++;if($s.Fail -cin @('DisposeRecord','BothDispose')){throw 'record dispose failure'};if($s.Overrun -ceq 'DisposeRecord'){$s.Now=3001L}}.GetNewClosure()
        DisposeReader={param($Reader);$s.ReaderDisposes++;$s.Now++;if($s.Fail -cin @('DisposeReader','BothDispose')){throw 'reader dispose failure'};if($s.Overrun -ceq 'DisposeReader'){$s.Now=3001L}}.GetNewClosure()
    }
    return @{State=$s;Backend=$b}
}
$fake=New-Fake;$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.Complete -and $result.Exhausted -and -not $result.TotalBudgetExceeded) 'pre-budget null empty'
Equal $result.ReadAttempts 1
Equal $fake.State.Timeouts[0] 2000
Equal $result.BatchSize 64
Equal $fake.State.Creates 1
Equal $fake.State.XPath (Get-CngS5157V2Window).XPath
$fake=New-Fake @($xml,$xml);$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.Complete -and $result.Exhausted) 'two records null'
Equal $result.ReadAttempts 3
Equal $result.Records.Count 2
Equal $fake.State.RecordDisposes 2
Equal $fake.State.ReaderDisposes 1
Equal $result.CapturedBytes (2*$bytes.Length)
Equal $fake.State.Files['record-000.xml'].Length $bytes.Length
$fake=New-Fake @($xml) '' '' 1600;$result=Invoke-CngS5157V2Core $request $fake.Backend
Equal $fake.State.Timeouts[0] 2000
Check ($fake.State.Timeouts[1] -lt 1400 -and $fake.State.Timeouts[1] -gt 0) 'remaining min'
Check ($result.TotalBudgetExceeded -and -not $result.Complete -and -not $result.Exhausted -and -not $result.ReadExceptionObserved) 'null after budget'
$fake=New-Fake @() 'Read';$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.ReadExceptionObserved -and -not $result.Exhausted -and -not $result.Complete -and -not $result.TotalBudgetExceeded) 'throw distinct'
Equal $result.ReadAttempts 1
Equal $result.Records.Count 0
Equal $result.ExceptionPhase 'Read'
Check ($result.PrimaryError.Chain.Count -gt 0)
foreach($entry in $result.PrimaryError.Chain){Check (-not $entry.NativeErrorCodeAvailable -and $null -eq $entry.NativeErrorCode) 'no guessed 1460';Check $entry.HResultAvailable}
$fake=New-Fake @($xml) 'LaterRead';$result=Invoke-CngS5157V2Core $request $fake.Backend
Equal $result.ReadAttempts 2
Equal $result.Records.Count 1
Equal $result.Records[0].Sha256 (Get-CngS5157V2Hash $bytes)
foreach($phase in @('Create','BatchSize','Read','ToXml','Save','DisposeRecord','DisposeReader','BothDispose')) {
    $fake=New-Fake @($xml) $phase;$result=Invoke-CngS5157V2Core $request $fake.Backend
    Check (-not $result.Complete) ('failure '+$phase)
    if($phase -cin @('DisposeRecord','DisposeReader','BothDispose')){Check ($result.CleanupErrors.Count -gt 0);Equal $result.Records.Count 1}
    else {Check ($null -ne $result.PrimaryError);Equal $result.ExceptionPhase $phase}
    if($phase -ceq 'BothDispose'){Equal $result.CleanupErrors.Count 2}
    if($phase -cne 'Create'){Equal $fake.State.ReaderDisposes 1}
}
foreach($phase in @('Create','BatchSize','Read','ToXml','Save','DisposeRecord','DisposeReader')) {
    $fake=New-Fake @($xml) '' $phase;$result=Invoke-CngS5157V2Core $request $fake.Backend
    Check ($result.TotalBudgetExceeded -and -not $result.Complete -and -not $result.ReadExceptionObserved) ('overrun '+$phase)
    if($phase -cin @('Create','BatchSize')){Equal $result.ReadAttempts 0}
    if($phase -cin @('ToXml','Read')){Equal $fake.State.RecordDisposes 1}
}
$fake=New-Fake (@($xml)*64);$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.Truncated -and -not $result.Complete -and -not $result.Exhausted)
Equal $result.ReadAttempts 64
Equal $result.Records.Count 64
$padding='';foreach($n in 0..7){$padding+='<Data Name="Padding'+$n+'">'+('x'*3000)+'</Data>'}
$pad=Make-Xml '2026-11-05T03:48:48.7479678Z' $padding
$fake=New-Fake (@($pad)*64);$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.Truncated -and -not $result.Complete -and $result.CapturedBytes -le 524288)
Check $result.Records[-1].Truncated
Check ($null -eq $result.Records[-1].RawSha256)
$fake=New-Fake @($xml+('x'*32768));$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.Truncated -and $result.Records[0].Truncated -and -not $result.Malformed)
$fake=New-Fake @((Make-Xml '2026-11-05T03:48:48.7479677Z'));$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.Malformed -and -not $result.Complete -and $result.Records.Count -eq 1)
$fake=New-Fake @($xml);$s=$fake.State
$fake.Backend.Save={param($Name,[byte[]]$Bytes);return @{Name=$Name;Length=$Bytes.Length;Sha256=('B'*64);GuestReadbackVerified=$true}}
$result=Invoke-CngS5157V2Core $request $fake.Backend
Equal $result.ExceptionPhase 'Save'
Check (-not $result.Complete -and $null -ne $result.PrimaryError)
# Unpaired surrogate fails capture, keeping its actual phase through disposal.
$fake=New-Fake @([string][char]0xD800);$result=Invoke-CngS5157V2Core $request $fake.Backend
Equal $result.ExceptionPhase 'Capture'
Check (-not $result.Complete)
# Preserve a primary ToXml error alongside both independent cleanup failures.
$fake=New-Fake @($xml) 'ToXml';$s=$fake.State
$fake.Backend.DisposeRecord={param($Record);$s.RecordDisposes++;throw 'additional record cleanup'}.GetNewClosure()
$fake.Backend.DisposeReader={param($Reader);$s.ReaderDisposes++;throw 'additional reader cleanup'}.GetNewClosure()
$result=Invoke-CngS5157V2Core $request $fake.Backend
Equal $result.ExceptionPhase 'ToXml'
Equal $result.CleanupErrors.Count 2
Check (-not $result.Complete -and $null -ne $result.PrimaryError)
# Capture clock overrun; no later Save/read starts after the observed budget.
$fake=New-Fake @($xml);$s=$fake.State;$counter=@{Count=0}
$fake.Backend.Now={
    $counter.Count++
    if($counter.Count -eq 11){$s.Now=3001L}
    return $s.Now
}.GetNewClosure()
$result=Invoke-CngS5157V2Core $request $fake.Backend
Check ($result.TotalBudgetExceeded -and -not $result.Complete -and $result.Records.Count -eq 0) 'capture overrun'
Equal $fake.State.Reads 1
Equal $fake.State.Saved 0
Equal $fake.State.RecordDisposes 1
Reject {New-CngS5157V2WindowsBackend 'never'} 'V2_WINDOWS_BACKEND_FIXED_ENTRY_ONLY'
# Public error availability and bounded chain; never decode HResult as native code.
try {throw (New-Object ComponentModel.Win32Exception(1460,'explicit fake native code'))} catch {$err=Get-CngS5157V2Error $_ 'Read'}
Check (@($err.Chain | Where-Object {$_.NativeErrorCodeAvailable -and $_.NativeErrorCode -eq 1460}).Count -eq 1)
$ex=New-Object InvalidOperationException('x'*1200)
for($i=0;$i -lt 10;$i++){$ex=New-Object InvalidOperationException(('x'*1200),$ex)}
try {throw $ex} catch {$err=Get-CngS5157V2Error $_ 'Read'}
Equal $err.Chain.Count 8
Check $err.ChainTruncated
foreach($entry in $err.Chain){Check ($entry.Message.Length -le 1024);Check $entry.MessageTruncated}
# Full envelope built from in-memory fake saved bytes; no disk/event API.
$fake=New-Fake @($xml);$diagnostic=Invoke-CngS5157V2Core $request $fake.Backend
$facts=[ordered]@{Sid=$request.ExpectedGuestSid;Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG';Build='26300';PhysicalNICs=0;IsAdministrator=$true;TimeZone='China Standard Time';Utc='2026-11-05T05:00:00.0000000Z'}
Assert-CngS5157V2GuestFacts $facts;$script:cases++
foreach($change in @(@('Sid','other'),@('PhysicalNICs',1),@('IsAdministrator',$false),@('Model','HOST'),@('TimeZone','UTC'))) {
    $bad=@{};foreach($k in $facts.Keys){$bad[$k]=$facts[$k]};$bad[$change[0]]=$change[1];Reject {Assert-CngS5157V2GuestFacts $bad}
}
$metadata=[ordered]@{Schema='CNG_SECURITY5157_READER_DIAGNOSTIC_V2';Nonce=$nonce;SourceSha256=$hash;Window=(Get-CngS5157V2Window);Diagnostic=$diagnostic
    GuestBefore=$facts;GuestAfter=$facts;PostGuestGuardPassed=$true;SourceUnchanged=$true
    Provenance=[ordered]@{Kind='GUEST_SAVED_TOXML_UTF8_NO_BOM';GuestSavedRenderedBytes=$true;GuestSavedRenderedBytesTransported=$false
        IndependentGuestIdentityProved=$false;ProcessIdentityProved=$false;NoBlockProved=$false;ProductionAuthorized=$false;HardDeadline=$false}}
$s=$fake.State;$readSaved={param($Name);return ,([byte[]]$s.Files[$Name])}.GetNewClosure()
$envelope=New-CngS5157V2Envelope $metadata $fake.Backend $readSaved
$parsed=ConvertFrom-Json $envelope
Equal $parsed.Files.Count 2
Equal $parsed.Files[1].Name 'metadata.json'
Equal ([Convert]::FromBase64String($parsed.Files[0].Base64).Length) $bytes.Length
Reject {New-CngS5157V2Envelope $metadata $fake.Backend {param($Name);return ,([byte[]]@(1,2))}} 'V2_EXPORT_READBACK'
Check $parsed.Finalization.ReaderCompleteAfterExport
Check (-not $parsed.Finalization.TotalBudgetExceeded -and -not $parsed.Finalization.HardDeadline)
# Metadata/export I/O can overrun after the immutable metadata snapshot.
$s.Now=3001L
$late=ConvertFrom-Json (New-CngS5157V2Envelope $metadata $fake.Backend $readSaved)
Check ($late.Finalization.TotalBudgetExceeded -and -not $late.Finalization.ReaderCompleteAfterExport)
Equal $late.Finalization.ObservedElapsedMs 3002L

# AST imports and ordinary invocation remain inert, even with accidental dot-source switches.
& {
    function Get-CimInstance {throw 'UNEXPECTED_OS_API'}
    function Get-NetAdapter {throw 'UNEXPECTED_OS_API'}
    function Set-ExecutionPolicy {throw 'UNEXPECTED_POLICY_API'}
    . ([scriptblock]::Create([IO.File]::ReadAllText($source))) -ExecuteFixedOperation -RequestJson 'invalid' -ExpectedSourceSha256 'invalid'
    $script:cases++
}
$default=& ([scriptblock]::Create([IO.File]::ReadAllText($source)))
Check ($null -eq $default) 'default inert'
# Emit an optional closed fixture for independent Python parity. Only explicitly requested test path.
if($env:CNG_S5157_V2_FAKE_FIXTURE) {
    if($env:CNG_S5157_V2_FAKE_FIXTURE -notmatch 'security5157-reader-v2-guest-'){throw 'V2_TEST_FIXTURE_NAME'}
    [IO.File]::WriteAllText($env:CNG_S5157_V2_FAKE_FIXTURE,$envelope,(Get-CngS5157V2Utf8))
}
Write-Host ('A750P0_SECURITY5157_V2_PURE_CHECKS='+$script:cases)
Write-Host 'A750P0_SECURITY5157_V2_REAL_EVENT_API_CALLS=0'
Write-Host 'A750P0_SECURITY5157_V2_REAL_VM_POLICY_AUDIT_NETWORK_API_CALLS=0'
