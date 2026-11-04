# Independent read of EXISTING Guest Security/5157 records. No audit-policy,
# collection, subscription, networking, process launch or event-log mutation.
# Official schema: https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157
# ReadEvent timeout: https://learn.microsoft.com/dotnet/api/system.diagnostics.eventing.reader.eventlogreader.readevent
# The outer exact-VM supervisor owns the hard wall clock bound: native reader
# construction/ToXml/Dispose have no cancellable timeout. This reader checks
# the 3000ms total around every operation and retains an overrun as incomplete.
[CmdletBinding()]
param([switch]$ReadExisting,[string]$StartFileTime='',[string]$EndFileTime='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Limit-Security5157Error {
    param([string]$Text)
    if($Text.Length -gt 512){return $Text.Substring(0,498)+'...[truncated]'}
    return $Text
}
function Get-Security5157Sha256 {
    param([byte[]]$Bytes)
    $hash=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','')}
    finally{$hash.Dispose()}
}
function ConvertTo-Security5157Unsigned {
    param([string]$Raw,[uint64]$Maximum,[bool]$AllowHex=$false)
    $result=@{Valid=$false;Value=$null;Format='INVALID'}
    [uint64]$number=0
    if($AllowHex -and $Raw -cmatch '^0[xX][0-9A-Fa-f]{1,16}$') {
        if([uint64]::TryParse($Raw.Substring(2),[Globalization.NumberStyles]::AllowHexSpecifier,
            [Globalization.CultureInfo]::InvariantCulture,[ref]$number)){$result.Format='HEXADECIMAL'}
    } elseif($Raw -cmatch '^(0|[1-9][0-9]{0,19})$') {
        if([uint64]::TryParse($Raw,[Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture,[ref]$number)){$result.Format='DECIMAL'}
    }
    if($result.Format -cne 'INVALID' -and $number -le $Maximum){$result.Valid=$true;$result.Value=$number}
    return $result
}
function ConvertTo-Security5157Utc {
    param([string]$Raw)
    $result=@{Valid=$false;FileTime=$null;Utc=$null}
    # XML examples can contain nine fractional digits. FILETIME resolution is
    # 100ns; extra nonzero digits are not silently rounded into a Probe window.
    if($Raw -cnotmatch '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$'){return $result}
    $base=$Matches[1];$fraction='';if($Matches.ContainsKey(2)){$fraction=$Matches[2]}
    if($fraction.Length -gt 7){if($fraction.Substring(7) -cnotmatch '^0+$'){return $result};$fraction=$fraction.Substring(0,7)}
    $normalized=$base+'.'+$fraction.PadRight(7,'0')+'Z'
    [DateTime]$utc=[DateTime]::MinValue
    $styles=[Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if(-not [DateTime]::TryParseExact($normalized,"yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
        [Globalization.CultureInfo]::InvariantCulture,$styles,[ref]$utc)){return $result}
    try{$result.FileTime=$utc.ToFileTimeUtc();$result.Utc=$utc.ToString('o');$result.Valid=$true}catch{}
    return $result
}
function New-Security5157Window {
    param([string]$Start,[string]$End)
    $first=ConvertTo-Security5157Unsigned $Start ([uint64][long]::MaxValue)
    $last=ConvertTo-Security5157Unsigned $End ([uint64][long]::MaxValue)
    if(-not $first.Valid -or -not $last.Valid -or $first.Value -eq 0 -or
        $last.Value -lt $first.Value -or $last.Value-$first.Value -gt 600000000L){throw 'SECURITY5157_WINDOW_ARGUMENTS'}
    try{$begin=[DateTime]::FromFileTimeUtc([long]$first.Value);$finish=[DateTime]::FromFileTimeUtc([long]$last.Value)}
    catch{throw 'SECURITY5157_WINDOW_ARGUMENTS'}
    $format="yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
    $beginText=$begin.ToString($format,[Globalization.CultureInfo]::InvariantCulture)
    $finishText=$finish.ToString($format,[Globalization.CultureInfo]::InvariantCulture)
    return @{StartFileTime=[long]$first.Value;EndFileTime=[long]$last.Value;StartUtc=$beginText;EndUtc=$finishText
        XPath=("*[System[(EventID=5157) and TimeCreated[@SystemTime >= '{0}' and @SystemTime <= '{1}']]]" -f $beginText,$finishText)}
}
function ConvertFrom-Security5157Xml {
    param([string]$Xml)
    $names=@('ProcessID','Application','Direction','SourceAddress','SourcePort','DestAddress','DestPort','Protocol','FilterRTID','LayerRTID')
    $fields=[ordered]@{}
    foreach($name in $names){$fields[$name]=@{Available=$false;Raw=$null;Valid=$false;Parsed=$null;Format=$null}}
    $result=@{SchemaValid=$false;Malformed=$false;Errors=@();Fields=$fields
        TimeCreated=@{Available=$false;Raw=$null;Valid=$false;FileTime=$null;Utc=$null}
        EventRecordID=@{Available=$false;Raw=$null;Valid=$false;Parsed=$null}
        ProcessIdSource='EventData.ProcessID';SystemExecutionProcessIdUsed=$false}
    $errors=New-Object 'Collections.Generic.List[string]'
    $stringReader=$null;$reader=$null
    try {
        if([Text.Encoding]::UTF8.GetByteCount($Xml) -gt 32768){throw 'XML_SIZE'}
        $settings=New-Object Xml.XmlReaderSettings
        $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
        $settings.MaxCharactersInDocument=32768;$settings.MaxCharactersFromEntities=0
        $stringReader=New-Object IO.StringReader($Xml)
        $reader=[Xml.XmlReader]::Create($stringReader,$settings)
        $document=New-Object Xml.XmlDocument;$document.XmlResolver=$null;$document.Load($reader)
        $ns=New-Object Xml.XmlNamespaceManager($document.NameTable)
        $ns.AddNamespace('e','http://schemas.microsoft.com/win/2004/08/events/event')
        $events=@($document.SelectNodes('/e:Event',$ns));$systems=@($document.SelectNodes('/e:Event/e:System',$ns))
        $data=@($document.SelectNodes('/e:Event/e:EventData',$ns))
        if($events.Count -ne 1 -or $systems.Count -ne 1 -or $data.Count -ne 1){throw 'XML_SHAPE'}
        $ids=@($systems[0].SelectNodes('e:EventID',$ns));$providers=@($systems[0].SelectNodes('e:Provider',$ns))
        $channels=@($systems[0].SelectNodes('e:Channel',$ns))
        if($ids.Count -ne 1 -or $ids[0].InnerText -cne '5157' -or $providers.Count -ne 1 -or
            $providers[0].GetAttribute('Name') -cne 'Microsoft-Windows-Security-Auditing' -or
            $providers[0].GetAttribute('Guid') -ine '{54849625-5478-4994-A5BA-3E3B0328C30D}' -or
            $channels.Count -ne 1 -or $channels[0].InnerText -cne 'Security'){throw 'XML_EVENT_IDENTITY'}
        $result.SchemaValid=$true
        $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $duplicates=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach($node in @($data[0].SelectNodes('e:Data',$ns))) {
            $name=$node.GetAttribute('Name')
            if(-not $name -or -not $seen.Add($name)){$null=$duplicates.Add($name);$errors.Add('DUPLICATE_OR_UNNAMED_FIELD:'+ $name);continue}
            if($fields.Contains($name)){$fields[$name].Available=$true;$fields[$name].Raw=$node.InnerText}
        }
        foreach($name in $duplicates){if($fields.Contains($name)){$fields[$name].Available=$false;$fields[$name].Raw=$null}}
        foreach($name in $names) {
            $field=$fields[$name];if(-not $field.Available){continue}
            $raw=[string]$field.Raw
            if($raw.Length -gt 4096 -or $raw -match '[\x00-\x1F\x7F]'){$errors.Add('FIELD_TEXT:'+ $name);continue}
            if($name -ceq 'Application'){$field.Valid=$raw.Length -gt 0;$field.Parsed=$raw;continue}
            if($name -ceq 'Direction'){$field.Valid=$raw -cmatch '^%%1459[23]$';$field.Parsed=$raw;continue}
            if($name -ceq 'SourceAddress' -or $name -ceq 'DestAddress') {
                $address=$null;$field.Valid=[Net.IPAddress]::TryParse($raw,[ref]$address)
                if($field.Valid){$field.Parsed=$address.ToString()};continue
            }
            [uint64]$maximum=[uint64]::MaxValue
            if($name -ceq 'ProcessID'){$maximum=[uint32]::MaxValue}
            elseif($name -ceq 'SourcePort' -or $name -ceq 'DestPort'){$maximum=65535}
            elseif($name -ceq 'Protocol'){$maximum=255}
            $number=ConvertTo-Security5157Unsigned $raw $maximum ($name -ceq 'ProcessID')
            $field.Valid=$number.Valid;$field.Parsed=$number.Value;$field.Format=$number.Format
        }
        $times=@($systems[0].SelectNodes('e:TimeCreated',$ns));$records=@($systems[0].SelectNodes('e:EventRecordID',$ns))
        if($times.Count -eq 1 -and $times[0].HasAttribute('SystemTime')) {
            $raw=$times[0].GetAttribute('SystemTime');$parsed=ConvertTo-Security5157Utc $raw
            $result.TimeCreated=@{Available=$true;Raw=$raw;Valid=$parsed.Valid;FileTime=$parsed.FileTime;Utc=$parsed.Utc}
        } elseif($times.Count -gt 1){$errors.Add('DUPLICATE_TIME')}
        if($records.Count -eq 1) {
            $raw=$records[0].InnerText;$parsed=ConvertTo-Security5157Unsigned $raw ([uint64]::MaxValue)
            $result.EventRecordID=@{Available=$true;Raw=$raw;Valid=$parsed.Valid;Parsed=$parsed.Value}
        } elseif($records.Count -gt 1){$errors.Add('DUPLICATE_RECORD_ID')}
        foreach($name in $names){if($fields[$name].Available -and -not $fields[$name].Valid){$errors.Add('INVALID_FIELD:'+ $name)}}
        if($result.TimeCreated.Available -and -not $result.TimeCreated.Valid){$errors.Add('INVALID_TIME')}
        if($result.EventRecordID.Available -and -not $result.EventRecordID.Valid){$errors.Add('INVALID_RECORD_ID')}
    } catch {$errors.Add((Limit-Security5157Error $_.Exception.Message))}
    finally {
        if($null -ne $reader){try{$reader.Dispose()}catch{$errors.Add('XML_READER_DISPOSE')}}
        if($null -ne $stringReader){try{$stringReader.Dispose()}catch{$errors.Add('XML_STRING_DISPOSE')}}
    }
    $result.Errors=$errors.ToArray();$result.Malformed=$result.Errors.Count -gt 0
    return $result
}
function New-Security5157RawRecord {
    param([string]$Xml,[int]$RemainingBytes=32768)
    $byteCount=[Text.Encoding]::UTF8.GetByteCount($Xml)
    $cap=[Math]::Min(32768,[Math]::Max(0,$RemainingBytes))
    $full=$byteCount -le $cap
    $captured=$Xml
    if(-not $full) {
        # UTF8 needs at most four bytes per UTF16 code unit. This conservative
        # prefix does not split an encoded scalar and is explicitly truncated.
        $characters=[Math]::Min($Xml.Length,[int][Math]::Floor($cap/4))
        if($characters -gt 0 -and [char]::IsHighSurrogate($Xml[$characters-1])){$characters--}
        $captured=$Xml.Substring(0,$characters)
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes($captured);$hash=Get-Security5157Sha256 $bytes
    $parsed=$null;if($full){$parsed=ConvertFrom-Security5157Xml $Xml}
    return @{RawXml=$captured;RawBytes=$byteCount;CapturedBytes=$bytes.Length;CapturedSha256=$hash
        RawSha256=$(if($full){$hash}else{$null});RawComplete=$full;RawTruncated=(-not $full);Parsed=$parsed;WindowMatches=$false}
}
function Invoke-Security5157ReadCore {
    param([string]$Start,[string]$End,$Backend)
    $window=New-Security5157Window $Start $End
    $result=[ordered]@{Schema='CNG_A750P0_EXISTING_SECURITY5157_V1';Window=$window
        Complete=$false;Exhausted=$false;Truncated=$false;TimedOut=$false;Malformed=$false
        PrimaryError=$null;CleanupErrors=@();ReaderCreateAttempted=$false;ReaderCreated=$false
        ReadAttempts=0;CapturedBytes=0;ElapsedMs=0;Records=@();AuditPolicyChanged=$false
        AuditEnabledByReader=$false;ProcessIdentityProved=$false;NoBlockProved=$false;ProductionAuthorized=$false}
    $records=New-Object 'Collections.Generic.List[object]';$cleanup=New-Object 'Collections.Generic.List[string]'
    $reader=$null;$started=$null;$last=$null
    $clock={
        $now=[long](& $Backend.Now)
        if($now -lt 0 -or ($null -ne $last -and $now -lt $last)){throw 'SECURITY5157_CLOCK_REVERSED'}
        $last=$now
        if($null -eq $started){$started=$now}
        $result.ElapsedMs=$now-$started
        if($result.ElapsedMs -ge 3000){$result.TimedOut=$true}
    }
    try {
        . $clock
        $result.ReaderCreateAttempted=$true;$reader=& $Backend.Create $window.XPath
        $result.ReaderCreated=$null -ne $reader
        if(-not $result.ReaderCreated){throw 'SECURITY5157_READER_NULL'}
        . $clock
        while(-not $result.TimedOut -and $records.Count -lt 64) {
            $record=$null
            try {
                $remaining=3000-$result.ElapsedMs
                $timeout=[Math]::Min(250,$remaining)
                if($timeout -le 0){$result.TimedOut=$true;break}
                $result.ReadAttempts++;$record=& $Backend.Read $reader ([int]$timeout)
                . $clock
                if($null -eq $record){if(-not $result.TimedOut){$result.Exhausted=$true};break}
                $xml=[string](& $Backend.ToXml $record)
                $raw=New-Security5157RawRecord $xml (524288-$result.CapturedBytes)
                $records.Add($raw);$result.CapturedBytes+=$raw.CapturedBytes
                if(-not $raw.RawComplete){$result.Truncated=$true;break}
                if($raw.Parsed.Malformed -or -not $raw.Parsed.SchemaValid){$result.Malformed=$true;break}
                if($raw.Parsed.TimeCreated.Available -and $raw.Parsed.TimeCreated.Valid) {
                    $stamp=$raw.Parsed.TimeCreated.FileTime
                    $raw.WindowMatches=$stamp -ge $window.StartFileTime -and $stamp -le $window.EndFileTime
                }
                if(-not $raw.WindowMatches){$result.Malformed=$true;break}
                . $clock
                if($result.CapturedBytes -ge 524288){$result.Truncated=$true;break}
            } finally {
                if($null -ne $record){try{$null=& $Backend.DisposeRecord $record}catch{$cleanup.Add('RECORD_DISPOSE:'+ (Limit-Security5157Error $_.Exception.Message))}}
            }
            . $clock
            if($cleanup.Count){break}
        }
        if($records.Count -ge 64 -and -not $result.Exhausted){$result.Truncated=$true}
    } catch {$result.PrimaryError=Limit-Security5157Error $_.Exception.Message}
    finally {
        if($null -ne $reader){try{$null=& $Backend.DisposeReader $reader}catch{$cleanup.Add('READER_DISPOSE:'+ (Limit-Security5157Error $_.Exception.Message))}}
        try{. $clock}catch{if($null -eq $result.PrimaryError){$result.PrimaryError=Limit-Security5157Error $_.Exception.Message}else{$cleanup.Add('FINAL_CLOCK:'+ (Limit-Security5157Error $_.Exception.Message))}}
        $result.Records=$records.ToArray();$result.CleanupErrors=$cleanup.ToArray()
        $result.Complete=$result.ReaderCreated -and $result.Exhausted -and -not $result.Truncated -and
            -not $result.TimedOut -and -not $result.Malformed -and $null -eq $result.PrimaryError -and -not $cleanup.Count
    }
    return $result
}
function New-Security5157NativeBackend {
    $watch=[Diagnostics.Stopwatch]::StartNew()
    return @{
        Now={$watch.ElapsedMilliseconds}.GetNewClosure()
        Create={param($XPath)
            $query=New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security',[Diagnostics.Eventing.Reader.PathType]::LogName,$XPath)
            $query.ReverseDirection=$false;$query.TolerateQueryErrors=$false
            return New-Object Diagnostics.Eventing.Reader.EventLogReader($query)
        }
        Read={param($Reader,[int]$TimeoutMs);return $Reader.ReadEvent([TimeSpan]::FromMilliseconds($TimeoutMs))}
        ToXml={param($Record);return $Record.ToXml()}
        DisposeRecord={param($Record);$Record.Dispose()}
        DisposeReader={param($Reader);$Reader.Dispose()}
    }
}
function Get-Security5157GuestFacts {
    $system=Get-CimInstance -ClassName Win32_ComputerSystem
    $os=Get-CimInstance -ClassName Win32_OperatingSystem
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    return @{Manufacturer=[string]$system.Manufacturer;Model=[string]$system.Model
        ComputerName=[string]$env:COMPUTERNAME;Build=[string]$os.BuildNumber
        PhysicalNICs=@(Get-NetAdapter -Physical).Count
        IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        TimeZone=[TimeZoneInfo]::Local.Id;Utc=[DateTime]::UtcNow.ToString('o')}
}
function Assert-Security5157GuestFacts {
    param($Facts)
    if($Facts.Manufacturer -cne 'Microsoft Corporation' -or $Facts.Model -cne 'Virtual Machine' -or
        $Facts.ComputerName -cne 'DESKTOP-PKUS0NG' -or $Facts.Build -cne '26300' -or
        $Facts.PhysicalNICs -ne 0 -or $Facts.IsAdministrator -ne $true -or
        $Facts.TimeZone -cne 'China Standard Time'){throw 'SECURITY5157_NOT_EXACT_OFFLINE_GUEST'}
}
function Invoke-ExistingSecurity5157Read {
    param([string]$Start,[string]$End)
    $null=New-Security5157Window $Start $End
    $before=Get-Security5157GuestFacts;Assert-Security5157GuestFacts $before
    $result=Invoke-Security5157ReadCore $Start $End (New-Security5157NativeBackend)
    $result.GuardBefore=$before;$result.GuardAfter=$null;$result.PostGuestGuardPassed=$false
    try{$after=Get-Security5157GuestFacts;$result.GuardAfter=$after;Assert-Security5157GuestFacts $after;$result.PostGuestGuardPassed=$true}
    catch{$result.Complete=$false;$result.CleanupErrors+=@('POST_GUEST_GUARD:'+ (Limit-Security5157Error $_.Exception.Message))}
    return $result
}

# Dot-sourcing is definition-only even if switches are accidentally supplied.
if($MyInvocation.InvocationName -cne '.' -and $ReadExisting) {
    Invoke-ExistingSecurity5157Read $StartFileTime $EndFileTime
} elseif($MyInvocation.InvocationName -cne '.' -and ($StartFileTime -or $EndFileTime)) {
    throw 'SECURITY5157_EXPLICIT_READ_SWITCH_REQUIRED'
}
