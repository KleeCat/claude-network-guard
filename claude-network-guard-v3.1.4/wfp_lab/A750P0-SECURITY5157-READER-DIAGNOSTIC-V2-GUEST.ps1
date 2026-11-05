# Independent fixed historical Security/5157 reader. Default and imports are inert.
# Rendered ToXml UTF8 bytes only; no event/audit/policy/VM/network mutation.
[CmdletBinding()]
param([switch]$ExecuteFixedOperation,[string]$RequestJson='',[string]$ExpectedSourceSha256='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Get-CngS5157V2Hash {
    param([byte[]]$Bytes)
    $h=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','')} finally {$h.Dispose()}
}
function Get-CngS5157V2Utf8 {return New-Object Text.UTF8Encoding($false,$true)}
function Get-CngS5157V2Window {
    return [ordered]@{StartFileTime='134383241287479678';EndFileTime='134383241289915855'
        StartUtc='2026-11-05T03:48:48.7479678Z';EndUtc='2026-11-05T03:48:48.9915855Z'
        XPath="*[System[(EventID=5157) and TimeCreated[@SystemTime >= '2026-11-05T03:48:48.7479678Z' and @SystemTime <= '2026-11-05T03:48:48.9915855Z']]]"
        Channel='Security';PathType='LogName';ReverseDirection=$false;TolerateQueryErrors=$false}
}
function ConvertFrom-CngS5157V2Request {
    param([string]$Json,[string]$ExpectedHash)
    if((Get-CngS5157V2Utf8).GetByteCount($Json) -gt 8192 -or $ExpectedHash -cnotmatch '^[0-9A-F]{64}$'){throw 'V2_REQUEST_BOUND_OR_HASH'}
    # This closed request consists solely of string keys and string values.
    # Scan before ConvertFrom-Json so duplicate keys never disappear silently.
    $str='"(?:[^"\\\x00-\x1F]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"'
    $pair='\G[ \t\r\n]*('+ $str +')[ \t\r\n]*:[ \t\r\n]*('+ $str +')[ \t\r\n]*'
    $text=$Json.Trim([char[]]" `t`r`n")
    if($text.Length -lt 2 -or $text[0] -cne '{' -or $text[$text.Length-1] -cne '}'){throw 'V2_REQUEST_JSON'}
    $dict=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $offset=1
    while($offset -lt $text.Length-1) {
        # Match must be anchored at the current position.
        $rx=New-Object Text.RegularExpressions.Regex($pair,[Text.RegularExpressions.RegexOptions]::None,[TimeSpan]::FromSeconds(1))
        $m=$rx.Match($text,$offset)
        if(-not $m.Success -or $m.Index -ne $offset){throw 'V2_REQUEST_JSON'}
        $key=ConvertFrom-Json -InputObject $m.Groups[1].Value
        $value=ConvertFrom-Json -InputObject $m.Groups[2].Value
        if($dict.ContainsKey($key)){throw 'V2_REQUEST_DUPLICATE'}
        $dict.Add($key,$value);$offset+=$m.Length
        if($offset -eq $text.Length-1){break}
        if($text[$offset] -cne ','){throw 'V2_REQUEST_JSON'}
        $offset++
        if($offset -ge $text.Length-1){throw 'V2_REQUEST_JSON'}
    }
    $keys=@('Schema','Operation','Nonce','SourceSha256','StartFileTime','EndFileTime','StageDirectory','ExpectedGuestSid')
    if($dict.Count -ne $keys.Count){throw 'V2_REQUEST_KEYS'}
    foreach($key in $keys){if(-not $dict.ContainsKey($key) -or $dict[$key] -isnot [string]){throw 'V2_REQUEST_KEYS'}}
    $w=Get-CngS5157V2Window
    if($dict.Schema -cne 'CNG_SECURITY5157_READER_REQUEST_V2' -or $dict.Operation -cne 'READ_EXACT_037_WINDOW_ONCE' -or
       $dict.Nonce -cnotmatch '^[0-9a-f]{32}$' -or $dict.SourceSha256 -cne $ExpectedHash -or
       $dict.StartFileTime -cne $w.StartFileTime -or $dict.EndFileTime -cne $w.EndFileTime -or
       $dict.StageDirectory -cne ('C:\CDKTemp\CNG-Security5157-Reader-V2-'+$dict.Nonce) -or
       $dict.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001'){throw 'V2_REQUEST_FIXED_BINDING'}
    foreach($pair in @(@($w.StartFileTime,$w.StartUtc),@($w.EndFileTime,$w.EndUtc))) {
        $ft=[long]::Parse($pair[0],[Globalization.CultureInfo]::InvariantCulture)
        if([DateTime]::FromFileTimeUtc($ft).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",[Globalization.CultureInfo]::InvariantCulture) -cne $pair[1]){throw 'V2_REQUEST_FILETIME_ROUNDTRIP'}
    }
    return ,$dict
}
function Limit-CngS5157V2Text {
    param([string]$Text)
    if($Text.Length -le 1024){return $Text}
    $length=1024;if([char]::IsHighSurrogate($Text[$length-1])){$length--}
    return $Text.Substring(0,$length)
}
function Get-CngS5157V2Error {
    param($ErrorRecord,[string]$Phase)
    $chain=New-Object 'Collections.Generic.List[object]'
    $ex=$ErrorRecord.Exception
    $seen=New-Object 'Collections.Generic.HashSet[object]'
    while($null -ne $ex -and $chain.Count -lt 8 -and $seen.Add($ex)) {
        $hr=$null;$hex=$null;$hrAvailable=$false;$native=$null;$nativeAvailable=$false
        # Only concrete public instance properties; never private reflection or last-error decoding.
        $p=$ex.GetType().GetProperty('HResult',[Reflection.BindingFlags]'Public,Instance')
        if($null -ne $p -and $p.CanRead){try{$hr=[int]$p.GetValue($ex,$null);$hex='0x'+$hr.ToString('X8');$hrAvailable=$true}catch{}}
        $p=$ex.GetType().GetProperty('NativeErrorCode',[Reflection.BindingFlags]'Public,Instance')
        if($null -ne $p -and $p.CanRead -and $p.PropertyType -eq [int]){try{$native=[int]$p.GetValue($ex,$null);$nativeAvailable=$true}catch{}}
        $message=[string]$ex.Message
        $chain.Add([ordered]@{Type=$ex.GetType().FullName;Message=(Limit-CngS5157V2Text $message);MessageTruncated=($message.Length -gt 1024)
            HResultAvailable=$hrAvailable;HResult=$hr;HResultHex=$hex;NativeErrorCodeAvailable=$nativeAvailable;NativeErrorCode=$native})
        $ex=$ex.InnerException
    }
    return [ordered]@{Phase=$Phase;FullyQualifiedErrorId=(Limit-CngS5157V2Text ([string]$ErrorRecord.FullyQualifiedErrorId))
        CategoryInfo=(Limit-CngS5157V2Text ([string]$ErrorRecord.CategoryInfo));Chain=$chain.ToArray();ChainTruncated=($null -ne $ex)}
}
function ConvertTo-CngS5157V2Time {
    param([string]$Raw)
    if($Raw -cnotmatch '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$'){throw 'XML_TIME'}
    $base=$Matches[1];$fraction='';if($Matches.ContainsKey(2)){$fraction=$Matches[2]}
    if($fraction.Length -gt 7){if($fraction.Substring(7) -cnotmatch '^0+$'){throw 'XML_TIME_PRECISION'};$fraction=$fraction.Substring(0,7)}
    $styles=[Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $utc=[DateTime]::ParseExact(($base+'.'+$fraction.PadRight(7,'0')+'Z'),"yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",[Globalization.CultureInfo]::InvariantCulture,$styles)
    return $utc.ToFileTimeUtc()
}
function Assert-CngS5157V2Unsigned {
    param([string]$Raw,[uint64]$Maximum,[bool]$Hex=$false)
    [uint64]$n=0
    if($Hex -and $Raw -cmatch '^0[xX][0-9A-Fa-f]{1,16}$') {
        $valid=[uint64]::TryParse($Raw.Substring(2),[Globalization.NumberStyles]::AllowHexSpecifier,[Globalization.CultureInfo]::InvariantCulture,[ref]$n)
    } else {
        $valid=$Raw -cmatch '^(0|[1-9][0-9]{0,19})$'
        if($valid){$valid=[uint64]::TryParse($Raw,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$n)}
    }
    if(-not $valid -or $n -gt $Maximum){throw 'XML_UNSIGNED'}
}
function Test-CngS5157V2Xml {
    param([byte[]]$Bytes)
    $errors=New-Object 'Collections.Generic.List[string]';$r=$null;$sr=$null
    try {
        if($Bytes.Length -gt 32768 -or ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191)){throw 'XML_BYTES'}
        $xml=(Get-CngS5157V2Utf8).GetString($Bytes)
        $settings=New-Object Xml.XmlReaderSettings;$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
        $settings.MaxCharactersInDocument=32768;$settings.MaxCharactersFromEntities=0
        $sr=New-Object IO.StringReader($xml);$r=[Xml.XmlReader]::Create($sr,$settings)
        $doc=New-Object Xml.XmlDocument;$doc.XmlResolver=$null;$doc.Load($r)
        $ns=New-Object Xml.XmlNamespaceManager($doc.NameTable);$ns.AddNamespace('e','http://schemas.microsoft.com/win/2004/08/events/event')
        if($doc.DocumentElement.LocalName -cne 'Event' -or $doc.DocumentElement.NamespaceURI -cne 'http://schemas.microsoft.com/win/2004/08/events/event'){throw 'XML_ROOT'}
        $systems=@($doc.SelectNodes('/e:Event/e:System',$ns));$data=@($doc.SelectNodes('/e:Event/e:EventData',$ns))
        if($systems.Count -ne 1 -or $data.Count -ne 1){throw 'XML_SHAPE'}
        foreach($name in @('Provider','EventID','Channel','TimeCreated','EventRecordID')) {
            if(@($systems[0].SelectNodes(('e:'+$name),$ns)).Count -ne 1){throw 'XML_DUPLICATE_OR_MISSING_IDENTITY'}
        }
        if(@($systems[0].SelectNodes('e:Execution',$ns)).Count -gt 1){throw 'XML_DUPLICATE_EXECUTION'}
        $provider=$systems[0].SelectSingleNode('e:Provider',$ns)
        if($provider.GetAttribute('Name') -cne 'Microsoft-Windows-Security-Auditing' -or $provider.GetAttribute('Guid') -ine '{54849625-5478-4994-A5BA-3E3B0328C30D}' -or
           $systems[0].SelectSingleNode('e:EventID',$ns).InnerText -cne '5157' -or $systems[0].SelectSingleNode('e:Channel',$ns).InnerText -cne 'Security'){throw 'XML_IDENTITY'}
        $ft=ConvertTo-CngS5157V2Time ($systems[0].SelectSingleNode('e:TimeCreated',$ns).GetAttribute('SystemTime'))
        if($ft -lt 134383241287479678L -or $ft -gt 134383241289915855L){throw 'XML_OUTSIDE_WINDOW'}
        Assert-CngS5157V2Unsigned ($systems[0].SelectSingleNode('e:EventRecordID',$ns).InnerText) ([uint64]::MaxValue)
        $execution=$systems[0].SelectSingleNode('e:Execution',$ns)
        if($null -ne $execution -and $execution.HasAttribute('ProcessID')){Assert-CngS5157V2Unsigned ($execution.GetAttribute('ProcessID')) ([uint32]::MaxValue)}
        $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach($node in @($data[0].SelectNodes('e:Data',$ns))) {
            $name=$node.GetAttribute('Name');$value=$node.InnerText
            if(-not $name -or -not $seen.Add($name)){throw 'XML_DUPLICATE_OR_UNNAMED_DATA'}
            if($value.Length -gt 4096 -or $value -match '[\x00-\x1F\x7F]' -or $node.ChildNodes.Count -gt 1 -or ($node.ChildNodes.Count -eq 1 -and $node.FirstChild.NodeType -notin @([Xml.XmlNodeType]::Text,[Xml.XmlNodeType]::CDATA))){throw 'XML_DATA_TEXT'}
            if($name -ceq 'ProcessID'){Assert-CngS5157V2Unsigned $value ([uint32]::MaxValue) $true}
            elseif($name -cin @('SourcePort','DestPort')){Assert-CngS5157V2Unsigned $value 65535}
            elseif($name -ceq 'Protocol'){Assert-CngS5157V2Unsigned $value 255}
            elseif($name -cin @('FilterRTID','LayerRTID')){Assert-CngS5157V2Unsigned $value ([uint64]::MaxValue)}
            elseif($name -ceq 'Direction' -and $value -cnotmatch '^%%1459[23]$'){throw 'XML_DIRECTION'}
            elseif($name -ceq 'Application' -and -not $value){throw 'XML_APPLICATION'}
            elseif($name -cin @('SourceAddress','DestAddress')){$ip=$null;if(-not [Net.IPAddress]::TryParse($value,[ref]$ip)){throw 'XML_ADDRESS'}}
        }
    } catch {$errors.Add((Limit-CngS5157V2Text $_.Exception.Message))}
    finally {if($null -ne $r){$r.Dispose()};if($null -ne $sr){$sr.Dispose()}}
    return ,$errors.ToArray()
}
function New-CngS5157V2Capture {
    param([string]$Xml,[int]$Remaining)
    $utf8=Get-CngS5157V2Utf8;$full=$utf8.GetBytes($Xml);$cap=[Math]::Min(32768,[Math]::Max(0,$Remaining))
    $length=[Math]::Min($full.Length,$cap)
    if($length -lt $full.Length){while($length -gt 0 -and ($full[$length] -band 192) -eq 128){$length--}}
    $bytes=New-Object byte[] $length
    if($length -gt 0){[Array]::Copy($full,$bytes,$length)}
    return @{Bytes=$bytes;OriginalLength=$full.Length;Truncated=($length -lt $full.Length)}
}
function Update-CngS5157V2Clock {
    param($State,$Backend)
    $now=& $Backend.Now
    if(($now -isnot [int] -and $now -isnot [long]) -or $now -lt 0 -or ($null -ne $State.Last -and $now -lt $State.Last)){throw 'V2_CLOCK_INVALID'}
    $State.Last=[long]$now
    if($null -eq $State.Start){$State.Start=[long]$now}
    $State.Result.ElapsedMs=[long]$now-$State.Start
    if($State.Result.ElapsedMs -ge 3000){$State.Result.TotalBudgetExceeded=$true}
}
function Invoke-CngS5157V2Phase {
    param($State,$Backend,[string]$Phase,[scriptblock]$Action,[switch]$ClockAlreadyRead)
    if(-not $ClockAlreadyRead){Update-CngS5157V2Clock $State $Backend}
    $before=$State.Result.ElapsedMs;$State.CurrentPhase=$Phase
    if($State.Result.TotalBudgetExceeded -and $Phase -cnotin @('Create','DisposeRecord','DisposeReader')){return @{Value=$null;Skipped=$true}}
    try {$value=& $Action;return @{Value=$value}}
    finally {
        Update-CngS5157V2Clock $State $Backend
        $State.Phases.Add([ordered]@{Phase=$Phase;BeforeMs=$before;AfterMs=$State.Result.ElapsedMs})
    }
}
function Invoke-CngS5157V2Core {
    param($Request,$Backend)
    $keys=@('Now','Create','BatchSize','Read','ToXml','Save','DisposeRecord','DisposeReader','Runtime')
    foreach($key in $keys){if(-not $Backend.ContainsKey($key) -or $Backend[$key] -isnot [scriptblock]){throw 'V2_BACKEND_INTERFACE'}}
    $r=[ordered]@{Settings=[ordered]@{PerCallMaxMs=2000;TotalBudgetMs=3000;MaxAttempts=64;MaxRecords=64;MaxXmlBytes=32768;MaxTotalXmlBytes=524288;AutomaticRetry=$false;BatchSizeChanged=$false;HardDeadline=$false}
        Runtime=(& $Backend.Runtime);ReaderCreateAttempted=$false;ReaderCreated=$false;BatchSize=$null;ReadAttempts=0;CapturedBytes=0;ElapsedMs=0L
        Exhausted=$false;Complete=$false;Truncated=$false;Malformed=$false;TotalBudgetExceeded=$false;ReadExceptionObserved=$false;ExceptionPhase=$null
        FirstReadStartedElapsedMs=$null;FirstReadFinishedElapsedMs=$null;RequestedReadTimeoutMs=@();PrimaryError=$null;CleanupErrors=@();Phases=@();Records=@()}
    $s=@{Result=$r;Start=$null;Last=$null;CurrentPhase='Create';FailedPhase=$null;Phases=(New-Object 'Collections.Generic.List[object]')}
    $records=New-Object 'Collections.Generic.List[object]';$cleanup=New-Object 'Collections.Generic.List[object]';$timeouts=New-Object 'Collections.Generic.List[int]'
    $reader=$null
    try {
        Update-CngS5157V2Clock $s $Backend
        $Backend.ObservationStart=$s.Start
        $r.ReaderCreateAttempted=$true
        $reader=(Invoke-CngS5157V2Phase $s $Backend 'Create' {& $Backend.Create (Get-CngS5157V2Window).XPath}).Value
        if($null -eq $reader){throw 'V2_NULL_READER'};$r.ReaderCreated=$true
        if(-not $r.TotalBudgetExceeded) {
            $batch=(Invoke-CngS5157V2Phase $s $Backend 'BatchSize' {& $Backend.BatchSize $reader}).Value
            if($r.TotalBudgetExceeded){$batch=$null}
            elseif(($batch -isnot [int] -and $batch -isnot [long]) -or $batch -le 0 -or $batch -gt [int]::MaxValue){throw 'V2_BATCH_READBACK'}
            if($null -ne $batch){$r.BatchSize=[int]$batch}
        }
        while(-not $r.TotalBudgetExceeded -and $r.ReadAttempts -lt 64 -and $records.Count -lt 64) {
            $record=$null
            try {
                Update-CngS5157V2Clock $s $Backend
                $remaining=3000-$r.ElapsedMs
                if($remaining -le 0){break}
                $timeout=[int][Math]::Min(2000,$remaining);$timeouts.Add($timeout);$r.ReadAttempts++
                if($r.ReadAttempts -eq 1){$r.FirstReadStartedElapsedMs=$r.ElapsedMs}
                try {$record=(Invoke-CngS5157V2Phase $s $Backend 'Read' {& $Backend.Read $reader $timeout} -ClockAlreadyRead).Value}
                finally {if($r.ReadAttempts -eq 1){$r.FirstReadFinishedElapsedMs=$r.ElapsedMs}}
                if($null -eq $record){if(-not $r.TotalBudgetExceeded){$r.Exhausted=$true};break}
                if($r.TotalBudgetExceeded){break}
                $xml=(Invoke-CngS5157V2Phase $s $Backend 'ToXml' {& $Backend.ToXml $record}).Value
                if($r.TotalBudgetExceeded){break}
                if($xml -isnot [string]){throw 'V2_TOXML_TYPE'}
                $capture=(Invoke-CngS5157V2Phase $s $Backend 'Capture' {New-CngS5157V2Capture $xml (524288-$r.CapturedBytes)}).Value
                if($r.TotalBudgetExceeded){break}
                $name='record-'+$records.Count.ToString('000')+'.xml';$bytes=$capture.Bytes
                $descriptor=(Invoke-CngS5157V2Phase $s $Backend 'Save' {& $Backend.Save $name $bytes}).Value
                if($null -eq $descriptor -and $r.TotalBudgetExceeded){break}
                $hash=Get-CngS5157V2Hash $bytes
                if($null -eq $descriptor -or @($descriptor.Keys).Count -ne 4 -or $descriptor.Name -cne $name -or
                   ($descriptor.Length -isnot [int] -and $descriptor.Length -isnot [long]) -or $descriptor.Length -ne $bytes.Length -or
                   $descriptor.Sha256 -cne $hash -or $descriptor.GuestReadbackVerified -isnot [bool] -or -not $descriptor.GuestReadbackVerified){throw 'V2_SAVE_READBACK'}
                $errors=@();if(-not $capture.Truncated){$errors=Test-CngS5157V2Xml $bytes}
                $records.Add([ordered]@{Name=$name;OriginalLength=$capture.OriginalLength;Length=$bytes.Length;Sha256=$hash
                    RawSha256=$(if($capture.Truncated){$null}else{$hash});Truncated=$capture.Truncated;GuestReadbackVerified=$true;ValidationErrors=@($errors)})
                $r.CapturedBytes+=$bytes.Length
                if($errors.Count){$r.Malformed=$true;break}
                if($capture.Truncated -or $r.CapturedBytes -ge 524288){$r.Truncated=$true;break}
            } catch {$s.FailedPhase=$s.CurrentPhase;throw} finally {
                if($null -ne $record){try {$null=Invoke-CngS5157V2Phase $s $Backend 'DisposeRecord' {& $Backend.DisposeRecord $record}}
                    catch {$cleanup.Add((Get-CngS5157V2Error $_ 'DisposeRecord'))}}
            }
            if($cleanup.Count){break}
        }
        if(($r.ReadAttempts -ge 64 -or $records.Count -ge 64) -and -not $r.Exhausted){$r.Truncated=$true}
    } catch {
        $phase=$s.CurrentPhase;if($null -ne $s.FailedPhase){$phase=$s.FailedPhase};$r.ExceptionPhase=$phase;$r.PrimaryError=Get-CngS5157V2Error $_ $phase
        if($phase -ceq 'Read'){$r.ReadExceptionObserved=$true}
    } finally {
        if($null -ne $reader){try {$null=Invoke-CngS5157V2Phase $s $Backend 'DisposeReader' {& $Backend.DisposeReader $reader}}
            catch {$cleanup.Add((Get-CngS5157V2Error $_ 'DisposeReader'))}}
        try {Update-CngS5157V2Clock $s $Backend} catch {$cleanup.Add((Get-CngS5157V2Error $_ 'Clock'))}
        $r.Records=$records.ToArray();$r.CleanupErrors=$cleanup.ToArray();$r.Phases=$s.Phases.ToArray();$r.RequestedReadTimeoutMs=$timeouts.ToArray()
        $r.Complete=$r.ReaderCreated -and $r.Exhausted -and -not $r.TotalBudgetExceeded -and -not $r.Truncated -and -not $r.Malformed -and $null -eq $r.PrimaryError -and $cleanup.Count -eq 0
    }
    return $r
}
function Assert-CngS5157V2NoReparse {
    param([string]$Path)
    $item=New-Object IO.DirectoryInfo($Path)
    while($null -ne $item) {
        if($item.Exists -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'V2_REPARSE_PATH'}
        $item=$item.Parent
    }
}
function Save-CngS5157V2Bytes {
    param([string]$Directory,[string]$Name,[byte[]]$Bytes,$HashCommand=(Get-Command Get-CngS5157V2Hash -CommandType Function),$ReparseCommand=(Get-Command Assert-CngS5157V2NoReparse -CommandType Function))
    if($Name -cnotmatch '^(metadata\.json|record-0[0-5][0-9]\.xml|record-06[0-3]\.xml)$'){throw 'V2_FILENAME'}
    $null=& $ReparseCommand $Directory
    $path=Join-Path $Directory $Name
    $stream=New-Object IO.FileStream($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    if(([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)){throw 'V2_REPARSE_FILE'}
    $readback=[IO.File]::ReadAllBytes($path)
    if($readback.Length -ne $Bytes.Length -or (& $HashCommand $readback) -cne (& $HashCommand $Bytes)){throw 'V2_DISK_READBACK'}
    return [ordered]@{Name=$Name;Length=$readback.Length;Sha256=(& $HashCommand $readback);GuestReadbackVerified=$true}
}
function Get-CngS5157V2GuestFacts {
    $system=Get-CimInstance -ClassName Win32_ComputerSystem;$os=Get-CimInstance -ClassName Win32_OperatingSystem
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$principal=New-Object Security.Principal.WindowsPrincipal($identity)
    return [ordered]@{Sid=$identity.User.Value;Manufacturer=[string]$system.Manufacturer;Model=[string]$system.Model;ComputerName=[string]$env:COMPUTERNAME
        Build=[string]$os.BuildNumber;PhysicalNICs=@(Get-NetAdapter -Physical).Count;IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        TimeZone=[TimeZoneInfo]::Local.Id;Utc=[DateTime]::UtcNow.ToString('o')}
}
function Assert-CngS5157V2GuestFacts {
    param($Facts)
    if($Facts.Sid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or $Facts.Manufacturer -cne 'Microsoft Corporation' -or
       $Facts.Model -cne 'Virtual Machine' -or $Facts.ComputerName -cne 'DESKTOP-PKUS0NG' -or $Facts.Build -cne '26300' -or
       $Facts.PhysicalNICs -isnot [int] -or $Facts.PhysicalNICs -ne 0 -or $Facts.IsAdministrator -isnot [bool] -or -not $Facts.IsAdministrator -or
       $Facts.TimeZone -cne 'China Standard Time'){throw 'V2_NOT_EXACT_OFFLINE_GUEST'}
}
function New-CngS5157V2WindowsBackend {
    param([string]$Directory)
    $stack=@(Get-PSCallStack)
    if($stack.Count -lt 2 -or $stack[1].Command -cne 'Invoke-CngS5157V2Operation'){throw 'V2_WINDOWS_BACKEND_FIXED_ENTRY_ONLY'}
    $watch=New-Object Diagnostics.Stopwatch
    $saveCommand=Get-Command Save-CngS5157V2Bytes -CommandType Function
    $hashCommand=Get-Command Get-CngS5157V2Hash -CommandType Function
    $reparseCommand=Get-Command Assert-CngS5157V2NoReparse -CommandType Function
    return @{
        Now={if(-not $watch.IsRunning){$watch.Start()};return $watch.ElapsedMilliseconds}.GetNewClosure()
        Create={param($XPath)
            $query=New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security',[Diagnostics.Eventing.Reader.PathType]::LogName,$XPath)
            $query.ReverseDirection=$false;$query.TolerateQueryErrors=$false
            return New-Object Diagnostics.Eventing.Reader.EventLogReader($query)
        }
        BatchSize={param($Reader);return $Reader.BatchSize}
        Read={param($Reader,[int]$TimeoutMs);return $Reader.ReadEvent([TimeSpan]::FromMilliseconds($TimeoutMs))}
        ToXml={param($Record);return $Record.ToXml()}
        Save={param($Name,[byte[]]$Bytes)
            # FunctionInfo captures exact definitions even when invoked from a local script scope.
            return & $saveCommand $Directory $Name $Bytes $hashCommand $reparseCommand
        }.GetNewClosure()
        DisposeRecord={param($Record);$Record.Dispose()}
        DisposeReader={param($Reader);$Reader.Dispose()}
        Runtime={
            $assembly=[Diagnostics.Eventing.Reader.EventLogReader].Assembly
            return [ordered]@{PowerShellVersion=$PSVersionTable.PSVersion.ToString();ClrVersion=[Environment]::Version.ToString()
                EventLogReaderAssembly=$assembly.FullName;EventLogReaderAssemblyVersion=$assembly.GetName().Version.ToString()}
        }
    }
}
function New-CngS5157V2Envelope {
    param($Metadata,$Backend,[scriptblock]$ReadSaved)
    $json=$Metadata | ConvertTo-Json -Depth 32 -Compress
    $bytes=(Get-CngS5157V2Utf8).GetBytes($json)
    if($bytes.Length -gt 262144){throw 'V2_METADATA_BOUND'}
    $meta=& $Backend.Save 'metadata.json' $bytes
    if($null -eq $meta -or @($meta.Keys).Count -ne 4 -or $meta.Name -cne 'metadata.json' -or
       ($meta.Length -isnot [int] -and $meta.Length -isnot [long]) -or $meta.Length -ne $bytes.Length -or
       $meta.Sha256 -cne (Get-CngS5157V2Hash $bytes) -or $meta.GuestReadbackVerified -isnot [bool] -or -not $meta.GuestReadbackVerified){throw 'V2_METADATA_READBACK'}
    $files=New-Object 'Collections.Generic.List[object]'
    foreach($descriptor in @($Metadata.Diagnostic.Records)+@($meta)) {
        $saved=& $ReadSaved $descriptor.Name
        if($saved -isnot [byte[]] -or $saved.Length -ne $descriptor.Length -or (Get-CngS5157V2Hash $saved) -cne $descriptor.Sha256){throw 'V2_EXPORT_READBACK'}
        $files.Add([ordered]@{Name=$descriptor.Name;Length=$saved.Length;Sha256=$descriptor.Sha256;Base64=[Convert]::ToBase64String($saved)})
    }
    $envelope=[ordered]@{Schema='CNG_SECURITY5157_READER_EXPORT_V2';Nonce=$Metadata.Nonce;SourceSha256=$Metadata.SourceSha256;Files=$files.ToArray()}
    # Render the expensive saved-file body before the final software observation.
    # Finalization is outside saved metadata to avoid rewriting CreateNew bytes.
    $body=$envelope | ConvertTo-Json -Depth 8 -Compress
    $now=& $Backend.Now
    if(($now -isnot [int] -and $now -isnot [long]) -or $now -lt $Backend.ObservationStart){throw 'V2_EXPORT_CLOCK'}
    $elapsed=[long]$now-$Backend.ObservationStart
    if($elapsed -lt $Metadata.Diagnostic.ElapsedMs){throw 'V2_EXPORT_CLOCK_REVERSED'}
    $final=[ordered]@{ObservedElapsedMs=$elapsed;TotalBudgetExceeded=($elapsed -ge 3000)
        ReaderCompleteAfterExport=($Metadata.Diagnostic.Complete -and $elapsed -lt 3000);HardDeadline=$false}
    $output=$body.Substring(0,$body.Length-1)+',"Finalization":'+($final | ConvertTo-Json -Compress)+'}'
    if((Get-CngS5157V2Utf8).GetByteCount($output) -gt 2097152){throw 'V2_ENVELOPE_BOUND'}
    return $output
}
function Invoke-CngS5157V2Operation {
    param([string]$Json,[string]$ExpectedHash)
    $request=ConvertFrom-CngS5157V2Request $Json $ExpectedHash
    # Hash actual unmodified on-disk function source. No self-literal hash.
    $source=$MyInvocation.MyCommand.ScriptBlock.File
    if(-not $source -or -not [IO.Path]::IsPathRooted($source)){throw 'V2_SOURCE_PATH'}
    Assert-CngS5157V2NoReparse (Split-Path -Parent $source)
    if(([IO.File]::GetAttributes($source) -band [IO.FileAttributes]::ReparsePoint) -or (Get-CngS5157V2Hash ([IO.File]::ReadAllBytes($source))) -cne $ExpectedHash){throw 'V2_SOURCE_HASH'}
    $before=Get-CngS5157V2GuestFacts;Assert-CngS5157V2GuestFacts $before
    $directory=$request.StageDirectory;Assert-CngS5157V2NoReparse $directory
    if([IO.Directory]::Exists($directory) -or [IO.File]::Exists($directory)){throw 'V2_STAGE_EXISTS'}
    $null=[IO.Directory]::CreateDirectory($directory)
    $backend=New-CngS5157V2WindowsBackend $directory
    $diagnostic=Invoke-CngS5157V2Core $request $backend
    $after=$null;$passed=$false;$unchanged=$false
    try {$after=Get-CngS5157V2GuestFacts;Assert-CngS5157V2GuestFacts $after;$passed=$true}
    catch {$diagnostic.CleanupErrors+=@(Get-CngS5157V2Error $_ 'PostGuestGuard');$diagnostic.Complete=$false}
    try {Assert-CngS5157V2NoReparse (Split-Path -Parent $source);if(([IO.File]::GetAttributes($source) -band [IO.FileAttributes]::ReparsePoint)){throw 'V2_SOURCE_REPARSE'};$unchanged=(Get-CngS5157V2Hash ([IO.File]::ReadAllBytes($source))) -ceq $ExpectedHash;if(-not $unchanged){throw 'V2_SOURCE_CHANGED'}}
    catch {$diagnostic.CleanupErrors+=@(Get-CngS5157V2Error $_ 'SourceRecheck');$diagnostic.Complete=$false}
    $metadata=[ordered]@{Schema='CNG_SECURITY5157_READER_DIAGNOSTIC_V2';Nonce=$request.Nonce;SourceSha256=$ExpectedHash;Window=(Get-CngS5157V2Window)
        Diagnostic=$diagnostic;GuestBefore=$before;GuestAfter=$after;PostGuestGuardPassed=$passed;SourceUnchanged=$unchanged
        Provenance=[ordered]@{Kind='GUEST_SAVED_TOXML_UTF8_NO_BOM';GuestSavedRenderedBytes=$true;GuestSavedRenderedBytesTransported=$false
            IndependentGuestIdentityProved=$false;ProcessIdentityProved=$false;NoBlockProved=$false;ProductionAuthorized=$false;HardDeadline=$false}}
    $reparseCommand=Get-Command Assert-CngS5157V2NoReparse -CommandType Function
    $readSaved={param($Name)
        $null=& $reparseCommand $directory
        $path=Join-Path $directory $Name
        if(([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)){throw 'V2_EXPORT_REPARSE'}
        return ,([IO.File]::ReadAllBytes($path))
    }.GetNewClosure()
    $expectedNames=@($diagnostic.Records | ForEach-Object {$_.Name})
    $actualFiles=@(Get-ChildItem -LiteralPath $directory -Force)
    if($actualFiles.Count -ne $expectedNames.Count){throw 'V2_STAGE_EXTRA_OR_MISSING_FILE'}
    foreach($file in $actualFiles){if($file.PSIsContainer -or $file.Name -cnotin $expectedNames -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'V2_STAGE_UNEXPECTED_FILE'}}
    return New-CngS5157V2Envelope $metadata $backend $readSaved
}

if($MyInvocation.InvocationName -cne '.') {
    if($ExecuteFixedOperation){Invoke-CngS5157V2Operation $RequestJson $ExpectedSourceSha256}
    elseif($RequestJson -or $ExpectedSourceSha256){throw 'V2_EXPLICIT_FIXED_OPERATION_REQUIRED'}
}
