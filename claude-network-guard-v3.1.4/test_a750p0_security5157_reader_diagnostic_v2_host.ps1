# Pure HOST byte/parser/policy fakes. Never access Windows VM/event/policy APIs.
param([string]$SourceRoot='', [switch]$DefinitionsOnly)
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
$root=$SourceRoot;if(-not $root){$root=Split-Path -Parent $MyInvocation.MyCommand.Path}
$source=Join-Path $root 'wfp_lab\A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-HOST.ps1'
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$parseErrors)
if(@($parseErrors).Count){throw ($parseErrors|Out-String)}
# AST source binding is preserved without changing any execution policy.
. $ast.GetScriptBlock()
$script:HostCases=0
function HCheck {param([bool]$Value,[string]$Label='');if(-not $Value){throw ('S5157_HOST_TEST_ASSERT:'+ $Label+':line='+$MyInvocation.ScriptLineNumber)};$script:HostCases++}
function HEqual {param($Actual,$Expected,[string]$Label='');if($Actual -cne $Expected){throw ('S5157_HOST_TEST_EQUAL:'+ $Label+':'+[string]$Actual+':'+[string]$Expected)};$script:HostCases++}
function HReject {param([scriptblock]$Action,[string]$Contains='');$failed=$false;try{$null=& $Action}catch{$failed=$true;if($Contains -and $_.Exception.Message -notlike ('*'+$Contains+'*')){throw}};if(-not $failed){throw ('S5157_HOST_TEST_UNEXPECTED_ACCEPT:case='+[string](Get-Variable change -ValueOnly -ErrorAction SilentlyContinue)+':bad='+[string](Get-Variable bad -ValueOnly -ErrorAction SilentlyContinue)+':'+ $Action.ToString())};$script:HostCases++}
function HJsonBytes {param($Value);return ,([Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Depth 64 -Compress)))}
function HClone {param($Value);return ConvertFrom-CngS5157V2HostJson (HJsonBytes $Value)}
function HXml {
    return '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>5157</EventID><TimeCreated SystemTime="2026-11-05T03:48:48.7479678Z"/><EventRecordID>123</EventRecordID><Execution ProcessID="4"/><Channel>Security</Channel></System><EventData><Data Name="ProcessID">0x1234</Data><Data Name="Application">\device\fixture.exe</Data><Data Name="Direction">%%14593</Data><Data Name="SourceAddress">127.0.0.1</Data><Data Name="SourcePort">49669</Data><Data Name="DestAddress">127.0.0.1</Data><Data Name="DestPort">7898</Data><Data Name="Protocol">6</Data><Data Name="FilterRTID">67501</Data><Data Name="LayerRTID">48</Data></EventData></Event>'
}
function HFixture {
    param([string]$Nonce=('a'*32),[string]$SourceHash=('A'*64),[switch]$Empty,[switch]$ReadError)
    $settings=[ordered]@{PerCallMaxMs=2000;TotalBudgetMs=3000;MaxAttempts=64;MaxRecords=64;MaxXmlBytes=32768;MaxTotalXmlBytes=524288;AutomaticRetry=$false;BatchSizeChanged=$false;HardDeadline=$false}
    $facts=[ordered]@{Sid='S-1-5-21-3004590264-1843702673-2202981626-1001';Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG';Build='26300';PhysicalNICs=0;IsAdministrator=$true;TimeZone='China Standard Time';Utc='2026-11-05T05:00:00.0000000Z'}
    $records=@();$xmls=@();$phases=@();$i=0L
    $phaseNames=@('Create','BatchSize','Read')
    if(-not $Empty -and -not $ReadError){$phaseNames+=@('ToXml','Capture','Save','DisposeRecord','Read')}
    $phaseNames+=@('DisposeReader')
    foreach($phase in $phaseNames){$phases+=@([ordered]@{Phase=$phase;BeforeMs=$i;AfterMs=($i+1)});$i++}
    if(-not $Empty -and -not $ReadError){
        $bytes=[Text.Encoding]::UTF8.GetBytes((HXml));$hash=Get-CngS5157V2HostHash $bytes;$xmls=@(,$bytes)
        $records=@([ordered]@{Name='record-000.xml';OriginalLength=$bytes.Length;Length=$bytes.Length;Sha256=$hash;RawSha256=$hash;Truncated=$false;GuestReadbackVerified=$true;ValidationErrors=@()})
    }
    $primary=$null
    if($ReadError){$primary=[ordered]@{Phase='Read';FullyQualifiedErrorId='FAKE_READ_ERROR';CategoryInfo='FAKE';Chain=@([ordered]@{Type='System.InvalidOperationException';Message='timeout wording only';MessageTruncated=$false;HResultAvailable=$true;HResult=-2146233079;HResultHex='0x80131509';NativeErrorCodeAvailable=$false;NativeErrorCode=$null});ChainTruncated=$false}}
    $attempts=if($records.Count){2}else{1};$timeoutArray=if($records.Count){@(2000,2000)}else{@(2000)}
    $d=[ordered]@{Settings=$settings;Runtime=[ordered]@{PowerShellVersion='FAKE';ClrVersion='FAKE';EventLogReaderAssembly='FAKE';EventLogReaderAssemblyVersion='FAKE'};ReaderCreateAttempted=$true;ReaderCreated=$true;BatchSize=64;ReadAttempts=$attempts;CapturedBytes=0;ElapsedMs=$i;Exhausted=(-not $ReadError);Complete=(-not $ReadError);Truncated=$false;Malformed=$false;TotalBudgetExceeded=$false;ReadExceptionObserved=[bool]$ReadError;ExceptionPhase=$null;FirstReadStartedElapsedMs=2;FirstReadFinishedElapsedMs=3;RequestedReadTimeoutMs=@($timeoutArray);PrimaryError=$primary;CleanupErrors=@();Phases=@($phases);Records=@($records)}
    if($records.Count){$d.CapturedBytes=$records[0].Length};if($ReadError){$d.ExceptionPhase='Read'}
    $m=[ordered]@{Schema='CNG_SECURITY5157_READER_DIAGNOSTIC_V2';Nonce=$Nonce;SourceSha256=$SourceHash;Window=(Get-CngS5157V2HostWindow);Diagnostic=$d;GuestBefore=$facts;GuestAfter=$facts;PostGuestGuardPassed=$true;SourceUnchanged=$true;Provenance=[ordered]@{Kind='GUEST_SAVED_TOXML_UTF8_NO_BOM';GuestSavedRenderedBytes=$true;GuestSavedRenderedBytesTransported=$false;IndependentGuestIdentityProved=$false;ProcessIdentityProved=$false;NoBlockProved=$false;ProductionAuthorized=$false;HardDeadline=$false}}
    return @{Metadata=$m;Xmls=$xmls;Finalization=[ordered]@{ObservedElapsedMs=($i+1);TotalBudgetExceeded=$false;ReaderCompleteAfterExport=(-not $ReadError);HardDeadline=$false}}
}
function HSeal {
    param($Fixture)
    $m=$Fixture.Metadata;$files=@();$i=0
    foreach($xml in $Fixture.Xmls){$files+=@([ordered]@{Name=('record-'+$i.ToString('000')+'.xml');Length=$xml.Length;Sha256=(Get-CngS5157V2HostHash $xml);Base64=[Convert]::ToBase64String($xml)});$i++}
    $bytes=HJsonBytes $m;$files+=@([ordered]@{Name='metadata.json';Length=$bytes.Length;Sha256=(Get-CngS5157V2HostHash $bytes);Base64=[Convert]::ToBase64String($bytes)})
    return [ordered]@{Schema='CNG_SECURITY5157_READER_EXPORT_V2';Nonce=$m.Nonce;SourceSha256=$m.SourceSha256;Files=@($files);Finalization=$Fixture.Finalization}
}
function HPolicy {
    $persistent=[ordered]@{MachinePolicy='Undefined';UserPolicy='Undefined';CurrentUser='RemoteSigned';LocalMachine='Restricted'}
    return [ordered]@{BeforeProcess='Undefined';BeforeEffective='RemoteSigned';BeforeEnvironment=$null;BeforePersistent=$persistent;AfterProcess='Undefined';AfterEffective='RemoteSigned';AfterEnvironment=$null;AfterPersistent=$persistent;RestoreRequired=$true;Restored=$true;PersistentUnchanged=$true}
}
if($DefinitionsOnly){return}
# Definitions/default entry and all forbidden OS command names are trapped.
$script:ActualOsCalls=0
foreach($name in @('Get-VM','Get-VMHardDiskDrive','Get-VMNetworkAdapter','Get-VMDvdDrive','Get-VMSnapshot','Get-VMMemory','Set-VMMemory','Start-VM','Wait-VM','Stop-VM','Get-CimInstance','Get-NetAdapter','Get-ExecutionPolicy','Set-ExecutionPolicy','Invoke-Command','New-PSSession','Get-Credential')){
    Set-Item -Path ('Function:\'+$name) -Value {$script:ActualOsCalls++;throw 'S5157_HOST_TEST_REAL_API_FORBIDDEN'}
}
HCheck ($null -eq (Invoke-CngS5157V2Host)) 'default entry inert'
HCheck ($null -eq (& $ast.GetScriptBlock())) 'source invocation inert'
HEqual $script:ActualOsCalls 0
foreach($valid in @('{"integer":134383241287479678,"bool":false,"null":null,"text":"2026-11-05T03:48:48.7479678Z"}','{"text":"\ud83d\udc31"}','{"a":[],"b":{}}')){$value=ConvertFrom-CngS5157V2HostJson ([Text.Encoding]::UTF8.GetBytes($valid));HCheck ($value -is [Collections.IDictionary])}
$value=ConvertFrom-CngS5157V2HostJson ([Text.Encoding]::UTF8.GetBytes('{"text":"2026-11-05T03:48:48.7479678Z","integer":134383241287479678}'))
HCheck ($value.text -is [string]);HEqual $value.integer 134383241287479678L
foreach($bad in @('{"x":1,"x":2}','{"x":1,"X":2}','{"x":1.0}','{"x":1e2}','{"x":01}','{"x":true,}','{"x":9223372036854775808}','{"x":"\ud800"}','{"x":[1,]}','{"x":"\q"}','{}x',('['*66+'0'+']'*66))){HReject {ConvertFrom-CngS5157V2HostJson ([Text.Encoding]::UTF8.GetBytes($bad))}}
HReject {ConvertFrom-CngS5157V2HostJson ([byte[]]@(255,254))};HReject {ConvertFrom-CngS5157V2HostJson ([byte[]]@(239,187,191,123,125))}
HReject {ConvertFrom-CngS5157V2HostJson ([Text.Encoding]::UTF8.GetBytes('{} ')) 2}
$f=HFixture;$envelope=HSeal $f;$bytes=HJsonBytes $envelope
$r=Read-CngS5157V2HostEnvelope $bytes ('a'*32) ('A'*64)
HCheck $r.Summary.GuestReaderComplete;HEqual $r.Summary.RecordCount 1;HCheck $r.Summary.Finalization.ReaderCompleteAfterExport
HReject {Read-CngS5157V2HostEnvelope $bytes ('b'*32) ('A'*64)};HReject {Read-CngS5157V2HostEnvelope $bytes ('a'*32) ('B'*64)}
foreach($change in @('Schema','Nonce','SourceSha256','Extra','Missing','DuplicateFile','Traversal','ExtraFile','BoolLength','WrongLength','WrongHash','Base64Whitespace','Base64Invalid','Base64Drift','MissingFile','WrongOrder','Count66','FinalizationMissing','FinalizationExtra','FinalizationBoolTime','FinalizationEarly','FinalizationPromotion')){
    $bad=HClone $envelope
    switch($change){
        'Schema' {$bad.Schema=$true};'Nonce' {$bad.Nonce='b'*32};'SourceSha256' {$bad.SourceSha256='B'*64};'Extra' {$bad.Add('Unknown',1)};'Missing' {$bad.Remove('Nonce')}
        'DuplicateFile' {$bad.Files=@($bad.Files[0],$bad.Files[0],$bad.Files[1])};'Traversal' {$bad.Files[0].Name='../record-000.xml'}
        'ExtraFile' {$bad.Files=@($bad.Files[0],$bad.Files[0],$bad.Files[1])};'BoolLength' {$bad.Files[0].Length=$true};'WrongLength' {$bad.Files[0].Length++}
        'WrongHash' {$bad.Files[0].Sha256='B'*64};'Base64Whitespace' {$bad.Files[0].Base64+=' '};'Base64Invalid' {$bad.Files[0].Base64='!!!'}
        'Base64Drift' {$bad.Files[0].Base64='a'+$bad.Files[0].Base64.Substring(1)};'MissingFile' {$bad.Files=@($bad.Files[1])};'WrongOrder' {$bad.Files=@($bad.Files[1],$bad.Files[0])}
        'Count66' {$bad.Files=@($bad.Files[0])*66};'FinalizationMissing' {$bad.Remove('Finalization')};'FinalizationExtra' {$bad.Finalization.Add('Unknown',1)}
        'FinalizationBoolTime' {$bad.Finalization.ObservedElapsedMs=$true};'FinalizationEarly' {$bad.Finalization.ObservedElapsedMs=0};'FinalizationPromotion' {$bad.Finalization.ObservedElapsedMs=3000;$bad.Finalization.TotalBudgetExceeded=$true}
    }
    HReject {Read-CngS5157V2HostEnvelope (HJsonBytes $bad) ('a'*32) ('A'*64)}
}
foreach($change in @('SchemaType','UnknownMetadata','MissingMetadata','WrongWindow','NumericFileTime','XPath','Channel','Reverse','Tolerance','Settings','SettingsBool','Runtime','GuestSid','GuestNIC','GuestModel','GuestAdmin','GuestTimezone','GuardMissing','SourcePromotion','Provenance','IdentityPromotion','ProcessPromotion','NoBlockPromotion','ProductionPromotion','ReadAttemptsBool','BatchMissing','ExceptionPhaseOrphan','TimeoutCount','Timeout2001','Phases','PhaseOrder','Primary','ReadExceptionPromotion','CapturedBytes','RecordUnknown','RecordHash','RecordLength','RecordName','RawSha','Readback','TruncatedPromotion','MalformedPromotion','ValidationUnknown')){
    $fixture=HFixture;$m=$fixture.Metadata;$d=$m.Diagnostic
    switch($change){
        'SchemaType' {$m.Schema=$true};'UnknownMetadata' {$m.Add('Unknown',1)};'MissingMetadata' {$m.Remove('Window')};'WrongWindow' {$m.Window.EndFileTime='134383241289915856'}
        'NumericFileTime' {$m.Window.StartFileTime=134383241287479678L};'XPath' {$m.Window.XPath='*'};'Channel' {$m.Window.Channel='System'};'Reverse' {$m.Window.ReverseDirection=$true};'Tolerance' {$m.Window.TolerateQueryErrors=$true}
        'Settings' {$d.Settings.TotalBudgetMs=4000};'SettingsBool' {$d.Settings.MaxRecords=$true};'Runtime' {$d.Runtime.Add('Unknown',1)}
        'GuestSid' {$m.GuestBefore.Sid='S-1-0'};'GuestNIC' {$m.GuestBefore.PhysicalNICs=1};'GuestModel' {$m.GuestBefore.Model='Physical'};'GuestAdmin' {$m.GuestBefore.IsAdministrator=$false};'GuestTimezone' {$m.GuestBefore.TimeZone='UTC'}
        'GuardMissing' {$m.GuestAfter=$null};'SourcePromotion' {$m.SourceUnchanged=$false};'Provenance' {$m.Provenance.Kind='HOST_REENCODED_STRING'}
        'IdentityPromotion' {$m.Provenance.IndependentGuestIdentityProved=$true};'ProcessPromotion' {$m.Provenance.ProcessIdentityProved=$true};'NoBlockPromotion' {$m.Provenance.NoBlockProved=$true};'ProductionPromotion' {$m.Provenance.ProductionAuthorized=$true}
        'ReadAttemptsBool' {$d.ReadAttempts=$true};'BatchMissing' {$d.BatchSize=$null};'ExceptionPhaseOrphan' {$d.ExceptionPhase='Read'};'TimeoutCount' {$d.RequestedReadTimeoutMs=@(2000)};'Timeout2001' {$d.RequestedReadTimeoutMs[0]=2001};'Phases' {$d.Phases[0].Add('Unknown',1)};'PhaseOrder' {$d.Phases[0].AfterMs=4}
        'Primary' {$d.PrimaryError=@{}};'ReadExceptionPromotion' {$d.ReadExceptionObserved=$true};'CapturedBytes' {$d.CapturedBytes++};'RecordUnknown' {$d.Records[0].Add('Xml','fake')}
        'RecordHash' {$d.Records[0].Sha256='B'*64};'RecordLength' {$d.Records[0].Length++};'RecordName' {$d.Records[0].Name='record-001.xml'};'RawSha' {$d.Records[0].RawSha256=$null};'Readback' {$d.Records[0].GuestReadbackVerified=$false}
        'TruncatedPromotion' {$d.Truncated=$true};'MalformedPromotion' {$d.Malformed=$true};'ValidationUnknown' {$d.Records[0].ValidationErrors=@(123)}
    }
    HReject {Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $fixture)) ('a'*32) ('A'*64)}
}
$f=HFixture -Empty;$r=Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $f)) ('a'*32) ('A'*64);HCheck ($r.Summary.GuestReaderComplete -and $r.Summary.RecordCount -eq 0)
$f=HFixture -ReadError;$r=Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $f)) ('a'*32) ('A'*64);HCheck (-not $r.Summary.GuestReaderComplete -and $r.Summary.ReadExceptionObserved -and -not $r.Summary.Exhausted)
$f=HFixture;$f.Finalization.ObservedElapsedMs=3000;$f.Finalization.TotalBudgetExceeded=$true;$f.Finalization.ReaderCompleteAfterExport=$false
$r=Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $f)) ('a'*32) ('A'*64);HCheck ($r.Summary.GuestReaderComplete -and -not $r.Summary.Finalization.ReaderCompleteAfterExport)
# Meaningful byte retention: malformed JSON saved before rejection; create-new
# prevents overwrite; decoded file readback hashes exactly match saved Guest data.
$temp=Join-Path ([IO.Path]::GetTempPath()) ('security5157-reader-v2-host-pure-'+[guid]::NewGuid().ToString('N'));$null=[IO.Directory]::CreateDirectory($temp)
try{
    $rawPath=Join-Path $temp 'raw.json';$dest=Join-Path $temp 'decoded'
    HReject {Save-CngS5157V2HostEnvelope ([Text.Encoding]::UTF8.GetBytes('{broken')) ('a'*32) ('A'*64) $rawPath $dest}
    HEqual ([IO.File]::ReadAllText($rawPath)) '{broken';HCheck (-not (Test-Path -LiteralPath $dest))
    HReject {Save-CngS5157V2HostEnvelope $bytes ('a'*32) ('A'*64) $rawPath $dest}
    $summary=Save-CngS5157V2HostEnvelope $bytes ('a'*32) ('A'*64) (Join-Path $temp 'valid.json') $dest
    HEqual $summary.FileCount 2;HEqual (Get-CngS5157V2HostHash ([IO.File]::ReadAllBytes((Join-Path $dest 'record-000.xml')))) $envelope.Files[0].Sha256
    HReject {Save-CngS5157V2HostEnvelope $bytes ('a'*32) ('A'*64) (Join-Path $temp 'second.json') $dest}
    HReject {Read-CngS5157V2HostEnvelope ([Text.Encoding]::UTF8.GetBytes(' '*2097153)) ('a'*32) ('A'*64)}
    $bad=HClone $envelope;$bad.Files[1].Length=262145;HReject {Read-CngS5157V2HostEnvelope (HJsonBytes $bad) ('a'*32) ('A'*64)}
}finally{[IO.Directory]::Delete($temp,$true)}
# Complete traces cannot erase record bytes/descriptors or phase evidence.
$f=HFixture;$f.Metadata.Diagnostic.Records=@();$f.Metadata.Diagnostic.CapturedBytes=0;$f.Xmls=@()
HReject {Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $f)) ('a'*32) ('A'*64)}
$f=HFixture;$f.Metadata.Diagnostic.Phases=@($f.Metadata.Diagnostic.Phases|Where-Object {$_.Phase -cne 'Save'})
HReject {Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $f)) ('a'*32) ('A'*64)}
$f=HFixture;$f.Metadata.Diagnostic.RequestedReadTimeoutMs[0]=1999
HReject {Read-CngS5157V2HostEnvelope (HJsonBytes (HSeal $f)) ('a'*32) ('A'*64)}
# Exact XML identity/window, numeric fields, duplicate data and DTD prohibition.
$xml=HXml
foreach($badXml in @($xml.Replace('7479678Z','7479677Z'),$xml.Replace('7479678Z','747967801Z'),$xml.Replace('<Channel>Security','<Channel>System'),$xml.Replace('EventID>5157','EventID>5156'),$xml.Replace('54849625','00000000'),$xml.Replace('Microsoft-Windows-Security-Auditing','Unknown'),$xml.Replace('</EventData>','<Data Name="ProcessID">4</Data></EventData>'),$xml.Replace('<Execution ProcessID="4"/>','<Execution ProcessID="4"/><Execution ProcessID="5"/>'),$xml.Replace('>49669<','>65536<'),$xml.Replace('>6<','>256<'),$xml.Replace('>0x1234<','>4294967296<'),$xml.Replace('>67501<','>18446744073709551616<'),$xml.Replace('>%%14593<','>Outbound<'),$xml.Replace('>127.0.0.1<','>invalid-ip<'),('<!DOCTYPE Event [<!ENTITY x "x">]>'+$xml),'<Event>')){
    HReject {Assert-CngS5157V2HostXml ([Text.Encoding]::UTF8.GetBytes($badXml))}
}
Assert-CngS5157V2HostXml ([Text.Encoding]::UTF8.GetBytes($xml.Replace('7479678Z','9915855Z')));$script:HostCases++
HReject {Assert-CngS5157V2HostXml ([byte[]]@(255,254,1))}
# Total XML bound is independently enforced before metadata/record matching.
$bad=HClone $envelope;$fileBytes=New-Object byte[] 32768;$fileHash=Get-CngS5157V2HostHash $fileBytes;$files=@()
for($n=0;$n -lt 17;$n++){$files+=@([ordered]@{Name=('record-'+$n.ToString('000')+'.xml');Length=32768;Sha256=$fileHash;Base64=[Convert]::ToBase64String($fileBytes)})}
$bad.Files=@($files)+@($bad.Files[-1]);HReject {Read-CngS5157V2HostEnvelope (HJsonBytes $bad) ('a'*32) ('A'*64)} 'XML_TOTAL_BOUND'
# Closed descriptors cannot hide an extra field or duplicate metadata property.
$bad=HClone $envelope;$bad.Files[0].Add('Unknown',1);HReject {Read-CngS5157V2HostEnvelope (HJsonBytes $bad) ('a'*32) ('A'*64)}
$bad=HClone $envelope;$meta=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($bad.Files[-1].Base64));$meta=$meta.Substring(0,$meta.Length-1)+',"Nonce":"'+('a'*32)+'"}'
$metaBytes=[Text.Encoding]::UTF8.GetBytes($meta);$bad.Files[-1].Base64=[Convert]::ToBase64String($metaBytes);$bad.Files[-1].Length=$metaBytes.Length;$bad.Files[-1].Sha256=Get-CngS5157V2HostHash $metaBytes
HReject {Read-CngS5157V2HostEnvelope (HJsonBytes $bad) ('a'*32) ('A'*64)} 'DUPLICATE_KEY'
# Reparse rejection tested using data-only filesystem metadata fake.
& {
    function Test-Path {param($LiteralPath);return $true}
    function Get-Item {param($LiteralPath,[switch]$Force,$ErrorAction);return [pscustomobject]@{Attributes=[IO.FileAttributes]::ReparsePoint}}
    HReject {Assert-CngS5157V2HostNoReparse 'C:\fake\output'} 'REPARSE'
}
# Actual policy transaction with fake process/environment/persistent callbacks.
foreach($fault in @('None','Execute','SetBypass','SetRestore','EnvironmentRestore','AfterMismatch','PersistentDrift','Managed')){
    $s=@{Process='Undefined';Effective='RemoteSigned';Environment=$null;Calls=@();Fault=$fault;Observations=0;Persistent=[ordered]@{MachinePolicy='Undefined';UserPolicy='Undefined';CurrentUser='RemoteSigned';LocalMachine='Restricted'}}
    if($fault -ceq 'Managed'){$s.Persistent.MachinePolicy='AllSigned'}
    $backend=@{
        Observe={
            $s.Calls+=@('Observe');$s.Observations++;$p=[ordered]@{};foreach($key in $s.Persistent.Keys){$p[$key]=$s.Persistent[$key]}
            if($s.Fault -ceq 'PersistentDrift' -and $s.Observations -ge 3){$p.LocalMachine='Unrestricted'}
            $process=$s.Process;if($s.Fault -ceq 'AfterMismatch' -and $s.Observations -ge 3){$process='Bypass'}
            return [ordered]@{Process=$process;Effective=$s.Effective;Environment=$s.Environment;Persistent=$p}
        }.GetNewClosure()
        SetProcess={param($Value);$s.Calls+=@('Set:'+ $Value);if(($s.Fault -ceq 'SetBypass' -and $Value -ceq 'Bypass') -or ($s.Fault -ceq 'SetRestore' -and $Value -ceq 'Undefined')){throw 'FAKE_SET_FAILURE'};$s.Process=$Value;$s.Effective=if($Value -ceq 'Bypass'){'Bypass'}else{'RemoteSigned'};$s.Environment=if($Value -ceq 'Bypass'){'Bypass'}else{$null}}.GetNewClosure()
        SetEnvironment={param($Value);$s.Calls+=@('RestoreEnvironment');if($s.Fault -ceq 'EnvironmentRestore'){throw 'FAKE_ENV_FAILURE'};$s.Environment=$Value}.GetNewClosure()
        Execute={$s.Calls+=@('Execute');if($s.Fault -ceq 'Execute'){throw 'FAKE_READ_FAILURE'};return '{"raw":"untouched"}'}.GetNewClosure()
    }
    $tx=Invoke-CngS5157V2HostPolicyTransaction $backend
    if($fault -ceq 'None'){HCheck ($tx.ProcessExecutionPolicy.Restored -and $tx.ProcessExecutionPolicy.PersistentUnchanged -and $null -eq $tx.PrimaryError -and $tx.CleanupErrors.Count -eq 0);HEqual ($s.Calls -join ',') 'Observe,Set:Bypass,Observe,Execute,Set:Undefined,RestoreEnvironment,Observe'}
    elseif($fault -ceq 'Execute'){HCheck ($tx.PrimaryError -like '*FAKE_READ_FAILURE*' -and $tx.ProcessExecutionPolicy.Restored);HCheck ($s.Calls -contains 'RestoreEnvironment')}
    elseif($fault -ceq 'Managed'){HCheck (-not $tx.ProcessExecutionPolicy.RestoreRequired -and $s.Calls -notcontains 'Set:Bypass' -and $null -ne $tx.PrimaryError)}
    else{HCheck ($null -ne $tx.PrimaryError -or $tx.CleanupErrors.Count -gt 0);HCheck ($s.Calls -contains 'Set:Undefined')}
}
Assert-CngS5157V2HostPolicy (HPolicy);$script:HostCases++
foreach($field in @('Restored','PersistentUnchanged','RestoreRequired')){$bad=HPolicy;$bad[$field]=$false;HReject {Assert-CngS5157V2HostPolicy $bad}}
HCheck ((Get-CngS5157V2HostGuestDispatchScript).ToString() -like '*& $sourcePath -ExecuteFixedOperation*') 'original file entry path'
HCheck ((Get-CngS5157V2HostGuestDispatchScript).ToString() -notmatch 'Set-ExecutionPolicy.*(CurrentUser|LocalMachine|MachinePolicy|UserPolicy)') 'no persistent policy writes'
# Run the exact nested stage callback on ordinary temporary directories. The
# Guest identity/byte guards stay outside this pure callback and run before it.
& {
    $dispatchAst=(Get-CngS5157V2HostGuestDispatchScript).Ast
    foreach($name in @('Assert-DispatchAncestors','Initialize-DispatchSourceDirectory')){
        $definitions=@($dispatchAst.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true))
        HEqual $definitions.Count 1
        . ([scriptblock]::Create($definitions[0].Extent.Text))
    }
    $temp=Join-Path ([IO.Path]::GetTempPath()) ('security5157-reader-v2-source-stage-pure-'+[guid]::NewGuid().ToString('N'))
    $null=[IO.Directory]::CreateDirectory($temp)
    $junctions=New-Object 'Collections.Generic.List[string]'
    try{
        $parent=Join-Path $temp 'missing-parent';$stage=Join-Path $parent ('stage-'+('a'*32))
        Initialize-DispatchSourceDirectory $stage
        HCheck ([IO.Directory]::Exists($parent)) 'missing shared parent created'
        HCheck ([IO.Directory]::Exists($stage)) 'nonce source directory created'
        HCheck ([IO.File]::Exists($stage+'.reservation')) 'nonce reservation retained'
        HEqual ([IO.File]::ReadAllBytes($stage+'.reservation').Length) 0 'reservation remains empty'
        $sentinel=Join-Path $parent 'shared-sentinel.txt';[IO.File]::WriteAllText($sentinel,'unchanged-shared-parent')
        $second=Join-Path $parent ('stage-'+('b'*32));Initialize-DispatchSourceDirectory $second
        HCheck ([IO.Directory]::Exists($second)) 'ordinary existing shared parent accepted'
        HEqual ([IO.File]::ReadAllText($sentinel)) 'unchanged-shared-parent' 'existing shared content preserved'
        $stageSentinel=Join-Path $stage 'nonce-sentinel.txt';[IO.File]::WriteAllText($stageSentinel,'unchanged-source')
        HReject {Initialize-DispatchSourceDirectory $stage}
        HEqual ([IO.File]::ReadAllText($stageSentinel)) 'unchanged-source' 'repeat does not overwrite source'
        $fileParent=Join-Path $temp 'parent-file';[IO.File]::WriteAllText($fileParent,'parent-file-original')
        $badStage=Join-Path $fileParent 'stage'
        HReject {Initialize-DispatchSourceDirectory $badStage} 'PARENT_NOT_DIRECTORY'
        HEqual ([IO.File]::ReadAllText($fileParent)) 'parent-file-original' 'parent file retained'
        HCheck (-not [IO.File]::Exists($badStage+'.reservation')) 'parent file rejected before reservation'
        $existing=Join-Path $parent 'existing-source';$null=[IO.Directory]::CreateDirectory($existing)
        $existingSentinel=Join-Path $existing 'keep.txt';[IO.File]::WriteAllText($existingSentinel,'existing-source-original')
        HReject {Initialize-DispatchSourceDirectory $existing} 'STAGE_EXISTS'
        HCheck ([IO.File]::Exists($existing+'.reservation')) 'existing source burns a nonce reservation'
        HEqual ([IO.File]::ReadAllText($existingSentinel)) 'existing-source-original' 'preexisting source retained'
        HReject {Initialize-DispatchSourceDirectory $existing}
        $reserved=Join-Path $parent 'reserved-source';[IO.File]::WriteAllText($reserved+'.reservation','previous-reservation')
        HReject {Initialize-DispatchSourceDirectory $reserved}
        HEqual ([IO.File]::ReadAllText($reserved+'.reservation')) 'previous-reservation' 'reservation bytes retained'
        HCheck (-not [IO.Directory]::Exists($reserved)) 'reservation conflict prevents source directory'
        $sourceFile=Join-Path $parent 'source-file';[IO.File]::WriteAllText($sourceFile,'source-file-original')
        HReject {Initialize-DispatchSourceDirectory $sourceFile} 'STAGE_EXISTS'
        HEqual ([IO.File]::ReadAllText($sourceFile)) 'source-file-original' 'preexisting source file retained'
        $target=Join-Path $temp 'junction-target';$null=[IO.Directory]::CreateDirectory($target)
        $link=Join-Path $temp 'parent-junction';$null=New-Item -ItemType Junction -Path $link -Target $target -ErrorAction Stop;$junctions.Add($link)
        $linkedStage=Join-Path $link 'stage'
        HReject {Initialize-DispatchSourceDirectory $linkedStage} 'REPARSE'
        HCheck (-not [IO.File]::Exists((Join-Path $target 'stage.reservation'))) 'junction parent rejected before reservation'
        HCheck (-not [IO.Directory]::Exists((Join-Path $target 'stage'))) 'junction parent target unchanged'
        $underLink=Join-Path (Join-Path $link 'missing-child') 'stage'
        HReject {Initialize-DispatchSourceDirectory $underLink} 'REPARSE'
        HCheck (-not [IO.Directory]::Exists((Join-Path $target 'missing-child'))) 'reparse ancestor rejected before parent creation'
        $stageLink=Join-Path $parent 'source-junction';$null=New-Item -ItemType Junction -Path $stageLink -Target $target -ErrorAction Stop;$junctions.Add($stageLink)
        HReject {Initialize-DispatchSourceDirectory $stageLink} 'REPARSE'
        HCheck (-not [IO.File]::Exists($stageLink+'.reservation')) 'reparse source rejected before reservation'
    }finally{
        foreach($junction in $junctions){[IO.Directory]::Delete($junction)}
        [IO.Directory]::Delete($temp,$true)
    }
}
# Execute the actual Windows shutdown callbacks with command fakes. An Off VM
# must not hide a Failed/Stopped job or a Receive-Job error.
& {
    $backendAst=$ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'New-CngS5157V2HostWindowsBackend'},$true)[0]
    $callbacks=@{}
    foreach($table in $backendAst.Body.FindAll({param($node) $node -is [Management.Automation.Language.HashtableAst]},$true)){
        foreach($entry in $table.KeyValuePairs){
            $key=$entry.Item1.SafeGetValue()
            if($key -cin @('NormalOff','EmergencyOff')){
                $node=$entry.Item2.FindAll({param($item) $item -is [Management.Automation.Language.ScriptBlockExpressionAst]},$true)[0]
                $callbacks[$key]=$node.ScriptBlock.GetScriptBlock()
            }
        }
    }
    HEqual $callbacks.Count 2
    function Get-VM {[CmdletBinding()]param([guid]$Id);return [pscustomobject]@{Id=$Id;State=$script:ShutdownFake.State}}
    function Stop-VM {[CmdletBinding()]param($VM,[switch]$AsJob,[switch]$Confirm,[switch]$TurnOff,[switch]$Force)
        $script:ShutdownFake.State='Off';$reason=$null
        if($script:ShutdownFake.Scenario -cne 'FailedNoReason'){$reason=New-Object InvalidOperationException('FAKE_JOB_FAILURE_REASON')}
        return [pscustomobject]@{State=$script:ShutdownFake.JobState;JobStateInfo=[pscustomobject]@{Reason=$reason}}
    }
    function Wait-Job {[CmdletBinding()]param($Job,[int]$Timeout);if($script:ShutdownFake.Scenario -ceq 'Timeout'){return $null};return $Job}
    function Receive-Job {[CmdletBinding()]param($Job);if($script:ShutdownFake.Scenario -ceq 'ReceiveError'){throw 'FAKE_JOB_RECEIVE_ERROR'}}
    function Remove-Job {[CmdletBinding()]param($Job,[switch]$Force);$script:ShutdownFake.RemoveCount++}
    $guardCommand={param([string]$State,[switch]$AllowContainmentState);if($State -cne $script:ShutdownFake.State){throw 'FAKE_GUARD_STATE'};return @{State=$State;Adapters=0}}
    foreach($name in @('NormalOff','EmergencyOff')){
        foreach($scenario in @('Completed','Failed','Stopped','FailedNoReason','ReceiveError','Timeout')){
            $jobState=if($scenario -cin @('Failed','FailedNoReason')){'Failed'}elseif($scenario -ceq 'Stopped'){'Stopped'}else{'Completed'}
            $script:ShutdownFake=@{Scenario=$scenario;State='Running';JobState=$jobState;RemoveCount=0}
            $pending=New-Object 'Collections.Generic.List[object]';$accepted=$false;$message=''
            try{$null=& $callbacks[$name];$accepted=$true}catch{$message=$_.Exception.Message}
            HEqual $accepted ($scenario -ceq 'Completed') ($name+':'+$scenario)
            HEqual $script:ShutdownFake.RemoveCount ([int]($scenario -ceq 'Completed')) 'failed job remains for recovery cleanup'
            if($scenario -cin @('Failed','Stopped')){HCheck ($message -like '*NONCOMPLETED*FAKE_JOB_FAILURE_REASON*') 'job state and reason retained'}
            if($scenario -ceq 'FailedNoReason'){HCheck ($message -like '*NONCOMPLETED*JOB_REASON_UNAVAILABLE*')}
            if($scenario -ceq 'ReceiveError'){HCheck ($message -like '*FAKE_JOB_RECEIVE_ERROR*')}
            if($scenario -ceq 'Timeout'){HCheck ($message -like '*SOFTWARE_TIMEOUT*')}
        }
    }
    Remove-Variable ShutdownFake -Scope Script
}
HEqual $script:ActualOsCalls 0
Write-Host ('A750P0_SECURITY5157_V2_HOST_PURE_CHECKS='+$script:HostCases)
Write-Host 'A750P0_SECURITY5157_V2_HOST_REAL_OS_API_CALLS=0'
