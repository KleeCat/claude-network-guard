# Additive, dormant HOST reader. No OS action occurs until explicit entry.
# Software waits are bounded observations, never an OS hard deadline.
Set-StrictMode -Version Latest

function Get-CngS5157V2HostHash {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','')}finally{$sha.Dispose()}
}
function Test-CngS5157V2HostInteger {
    param($Value,[long]$Min=0,[long]$Max=[long]::MaxValue)
    return (($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) -and $Value -ge $Min -and $Value -le $Max)
}
function Assert-CngS5157V2HostShape {
    param($Value,[string[]]$Names,[string]$Label)
    if($Value -isnot [Collections.IDictionary] -or $Value.Count -ne $Names.Count){throw ('S5157_HOST_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.Keys) -cnotcontains $name){throw ('S5157_HOST_SHAPE_'+$Label)}}
}
function Assert-CngS5157V2HostBool {
    param($Value,[bool]$Expected,[string]$Label)
    if($Value -isnot [bool] -or $Value -ne $Expected){throw ('S5157_HOST_BOOL_'+$Label)}
}
function Assert-CngS5157V2HostString {
    param($Value,[int]$Max=1024,[switch]$AllowNull)
    if($AllowNull -and $null -eq $Value){return}
    if($Value -isnot [string] -or $Value.Length -gt $Max){throw 'S5157_HOST_STRING_TYPE_BOUND'}
}
# This finite strict parser preserves timestamp strings and integer types in PS5.1
# and PS7. It rejects duplicate keys (including alternate case), floats, trailing
# data and unknown JSON syntax before schema validation. It never loads a type.
function ConvertFrom-CngS5157V2HostJson {
    param([byte[]]$Bytes,[int]$MaxBytes=2097152)
    if($Bytes.Length -lt 2 -or $Bytes.Length -gt $MaxBytes){throw 'S5157_HOST_JSON_BOUND'}
    $utf=New-Object Text.UTF8Encoding($false,$true)
    $text=$utf.GetString($Bytes)
    if($text[0] -eq [char]0xFEFF){throw 'S5157_HOST_JSON_BOM'}
    $state=@{Text=$text;Position=0;DateKindString=(Get-Command Microsoft.PowerShell.Utility\ConvertFrom-Json -CommandType Cmdlet).Parameters.ContainsKey('DateKind')}
    function Skip-CngS5157V2Space($S){while($S.Position -lt $S.Text.Length -and " `t`r`n".IndexOf($S.Text[$S.Position]) -ge 0){$S.Position++}}
    function Read-CngS5157V2String($S){
        $begin=$S.Position;$S.Position++
        $escaped=$false;$closed=$false
        while($S.Position -lt $S.Text.Length){
            $c=$S.Text[$S.Position];$S.Position++
            if([int]$c -lt 32){throw 'S5157_HOST_JSON_CONTROL'}
            if($c -eq '\'){
                if($S.Position -ge $S.Text.Length){throw 'S5157_HOST_JSON_ESCAPE'}
                $escape=$S.Text[$S.Position];$S.Position++
                if($escape -eq 'u'){
                    if($S.Position+4 -gt $S.Text.Length){throw 'S5157_HOST_JSON_UNICODE'}
                    $hex=$S.Text.Substring($S.Position,4);$S.Position+=4
                    if($hex -cnotmatch '^[0-9A-Fa-f]{4}$'){throw 'S5157_HOST_JSON_UNICODE'}
                    $code=[Convert]::ToInt32($hex,16)
                    if($code -ge 0xD800 -and $code -le 0xDBFF){
                        if($S.Position+6 -gt $S.Text.Length -or $S.Text.Substring($S.Position,2) -cne '\u'){throw 'S5157_HOST_JSON_SURROGATE'}
                        $low=$S.Text.Substring($S.Position+2,4)
                        if($low -cnotmatch '^[dD][c-fC-F][0-9A-Fa-f]{2}$'){throw 'S5157_HOST_JSON_SURROGATE'}
                        $S.Position+=6
                    }elseif($code -ge 0xDC00 -and $code -le 0xDFFF){throw 'S5157_HOST_JSON_SURROGATE'}
                }elseif('"\/bfnrt'.IndexOf($escape) -lt 0){throw 'S5157_HOST_JSON_ESCAPE'}
                continue
            }
            if($c -eq '"'){$closed=$true;break}
        }
        if(-not $closed){throw 'S5157_HOST_JSON_STRING'}
        $token=$S.Text.Substring($begin,$S.Position-$begin)
        # A JSON string token cannot contain a timestamp object or duplicate key.
        if($S.DateKindString){
            $value=Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $token -DateKind String -ErrorAction Stop
        }else{$value=Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $token -ErrorAction Stop}
        if($value -isnot [string]){throw 'S5157_HOST_JSON_STRING_TYPE'}
        $null=$utf.GetBytes($value)
        return $value
    }
    function Read-CngS5157V2Value($S,[int]$Depth){
        if($Depth -gt 64){throw 'S5157_HOST_JSON_DEPTH'}
        Skip-CngS5157V2Space $S
        if($S.Position -ge $S.Text.Length){throw 'S5157_HOST_JSON_END'}
        $c=$S.Text[$S.Position]
        if($c -eq '"'){return @{Value=(Read-CngS5157V2String $S)}}
        if($c -eq '{'){
            $obj=[ordered]@{};$S.Position++;Skip-CngS5157V2Space $S
            if($S.Position -lt $S.Text.Length -and $S.Text[$S.Position] -eq '}'){$S.Position++;return @{Value=$obj}}
            while($true){
                if($S.Position -ge $S.Text.Length -or $S.Text[$S.Position] -ne '"'){throw 'S5157_HOST_JSON_KEY'}
                $key=Read-CngS5157V2String $S
                if($obj.Contains($key)){throw 'S5157_HOST_JSON_DUPLICATE_KEY'}
                Skip-CngS5157V2Space $S
                if($S.Position -ge $S.Text.Length -or $S.Text[$S.Position] -ne ':'){throw 'S5157_HOST_JSON_COLON'}
                $S.Position++;$item=Read-CngS5157V2Value $S ($Depth+1);$obj.Add($key,$item.Value)
                Skip-CngS5157V2Space $S
                if($S.Position -ge $S.Text.Length){throw 'S5157_HOST_JSON_OBJECT_END'}
                $next=$S.Text[$S.Position];$S.Position++
                if($next -eq '}'){break};if($next -ne ','){throw 'S5157_HOST_JSON_OBJECT_DELIMITER'}
                Skip-CngS5157V2Space $S
            }
            return @{Value=$obj}
        }
        if($c -eq '['){
            $array=New-Object 'Collections.Generic.List[object]';$S.Position++;Skip-CngS5157V2Space $S
            if($S.Position -lt $S.Text.Length -and $S.Text[$S.Position] -eq ']'){$S.Position++;return @{Value=$array.ToArray()}}
            while($true){
                $item=Read-CngS5157V2Value $S ($Depth+1);$array.Add($item.Value);Skip-CngS5157V2Space $S
                if($S.Position -ge $S.Text.Length){throw 'S5157_HOST_JSON_ARRAY_END'}
                $next=$S.Text[$S.Position];$S.Position++
                if($next -eq ']'){break};if($next -ne ','){throw 'S5157_HOST_JSON_ARRAY_DELIMITER'}
            }
            return @{Value=$array.ToArray()}
        }
        foreach($literal in @('true','false','null')){
            if($S.Text.Substring($S.Position).StartsWith($literal,[StringComparison]::Ordinal)){
                $S.Position+=$literal.Length
                if($literal -ceq 'null'){return @{Value=$null}}
                return @{Value=($literal -ceq 'true')}
            }
        }
        $match=[regex]::Match($S.Text.Substring($S.Position),'^-?(?:0|[1-9][0-9]*)')
        if(-not $match.Success){throw 'S5157_HOST_JSON_TOKEN'}
        [long]$number=0
        if(-not [long]::TryParse($match.Value,[Globalization.NumberStyles]::AllowLeadingSign,[Globalization.CultureInfo]::InvariantCulture,[ref]$number)){throw 'S5157_HOST_JSON_INTEGER_RANGE'}
        $S.Position+=$match.Length
        return @{Value=$number}
    }
    $parsed=Read-CngS5157V2Value $state 0;Skip-CngS5157V2Space $state
    if($state.Position -ne $text.Length){throw 'S5157_HOST_JSON_TRAILING'}
    return ,$parsed.Value
}
function Get-CngS5157V2HostWindow {
    return [ordered]@{StartFileTime='134383241287479678';EndFileTime='134383241289915855';StartUtc='2026-11-05T03:48:48.7479678Z';EndUtc='2026-11-05T03:48:48.9915855Z';XPath="*[System[(EventID=5157) and TimeCreated[@SystemTime >= '2026-11-05T03:48:48.7479678Z' and @SystemTime <= '2026-11-05T03:48:48.9915855Z']]]";Channel='Security';PathType='LogName';ReverseDirection=$false;TolerateQueryErrors=$false}
}
function Assert-CngS5157V2HostWindow {
    param($Window)
    $expected=Get-CngS5157V2HostWindow
    Assert-CngS5157V2HostShape $Window @($expected.Keys) 'WINDOW'
    foreach($key in $expected.Keys){
        if($expected[$key] -is [bool]){Assert-CngS5157V2HostBool $Window[$key] $expected[$key] $key}
        elseif($Window[$key] -isnot [string] -or $Window[$key] -cne $expected[$key]){throw 'S5157_HOST_WINDOW'}
    }
}
function Assert-CngS5157V2HostRequest {
    param($Value,$Operation)
    Assert-CngS5157V2HostShape $Value @('Schema','Operation','Nonce','SourceSha256','StartFileTime','EndFileTime','StageDirectory','ExpectedGuestSid') 'REQUEST'
    $expected=[ordered]@{Schema='CNG_SECURITY5157_READER_REQUEST_V2';Operation='READ_EXACT_037_WINDOW_ONCE';Nonce=$Operation.Nonce;SourceSha256=$Operation.GuestSource.Sha256;StartFileTime='134383241287479678';EndFileTime='134383241289915855';StageDirectory=('C:\CDKTemp\CNG-Security5157-Reader-V2-'+$Operation.Nonce);ExpectedGuestSid=$Operation.ExpectedGuestSid}
    foreach($key in $expected.Keys){if($Value[$key] -isnot [string] -or $Value[$key] -cne $expected[$key]){throw ('S5157_HOST_REQUEST_'+$key)}}
}
function Assert-CngS5157V2HostUtc {
    param($Value)
    Assert-CngS5157V2HostString $Value 64
    [DateTime]$stamp=[DateTime]::MinValue
    if(-not [DateTime]::TryParseExact($Value,'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$stamp) -or $stamp.Kind -ne [DateTimeKind]::Utc){throw 'S5157_HOST_UTC'}
}
function Assert-CngS5157V2HostGuest {
    param($Value)
    Assert-CngS5157V2HostShape $Value @('Sid','Manufacturer','Model','ComputerName','Build','PhysicalNICs','IsAdministrator','TimeZone','Utc') 'GUEST'
    $expected=@{Sid='S-1-5-21-3004590264-1843702673-2202981626-1001';Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG';Build='26300';TimeZone='China Standard Time'}
    foreach($key in $expected.Keys){if($Value[$key] -isnot [string] -or $Value[$key] -cne $expected[$key]){throw ('S5157_HOST_GUEST_'+$key)}}
    if(-not (Test-CngS5157V2HostInteger $Value.PhysicalNICs 0 0)){throw 'S5157_HOST_GUEST_NIC'}
    Assert-CngS5157V2HostBool $Value.IsAdministrator $true 'GUEST_ADMIN';Assert-CngS5157V2HostUtc $Value.Utc
}
function Assert-CngS5157V2HostError {
    param($Value)
    Assert-CngS5157V2HostShape $Value @('Phase','FullyQualifiedErrorId','CategoryInfo','Chain','ChainTruncated') 'ERROR'
    foreach($field in @('Phase','FullyQualifiedErrorId','CategoryInfo')){Assert-CngS5157V2HostString $Value[$field] 1024}
    if($Value.Phase -cnotin @('Create','BatchSize','Read','ToXml','Capture','Save','DisposeRecord','DisposeReader','PostGuestGuard','SourceRecheck','Clock')){throw 'S5157_HOST_ERROR_PHASE'}
    if($Value.Chain -isnot [array] -or $Value.Chain.Count -lt 1 -or $Value.Chain.Count -gt 8 -or $Value.ChainTruncated -isnot [bool]){throw 'S5157_HOST_ERROR_CHAIN'}
    foreach($entry in $Value.Chain){
        Assert-CngS5157V2HostShape $entry @('Type','Message','MessageTruncated','HResultAvailable','HResult','HResultHex','NativeErrorCodeAvailable','NativeErrorCode') 'ERROR_ENTRY'
        Assert-CngS5157V2HostString $entry.Type 1024;Assert-CngS5157V2HostString $entry.Message 1024
        foreach($field in @('MessageTruncated','HResultAvailable','NativeErrorCodeAvailable')){if($entry[$field] -isnot [bool]){throw 'S5157_HOST_ERROR_BOOL'}}
        if($entry.HResultAvailable){
            if(-not (Test-CngS5157V2HostInteger $entry.HResult ([int]::MinValue) ([int]::MaxValue)) -or $entry.HResultHex -isnot [string] -or $entry.HResultHex -cnotmatch '^0x[0-9A-Fa-f]{8}$'){throw 'S5157_HOST_HRESULT'}
            $actual='0x'+([long]$entry.HResult -band 4294967295L).ToString('X8')
            if($actual -ine $entry.HResultHex){throw 'S5157_HOST_HRESULT_HEX'}
        }elseif($null -ne $entry.HResult -or $null -ne $entry.HResultHex){throw 'S5157_HOST_HRESULT_UNAVAILABLE'}
        if($entry.NativeErrorCodeAvailable){if(-not (Test-CngS5157V2HostInteger $entry.NativeErrorCode ([int]::MinValue) ([int]::MaxValue))){throw 'S5157_HOST_NATIVE_CODE'}}
        elseif($null -ne $entry.NativeErrorCode){throw 'S5157_HOST_NATIVE_UNAVAILABLE'}
    }
}
function Assert-CngS5157V2HostUnsigned {
    param([string]$Raw,[uint64]$Maximum,[switch]$Hex)
    [uint64]$value=0
    if($Hex -and $Raw -cmatch '^0[xX][0-9A-Fa-f]{1,16}$'){
        $valid=[uint64]::TryParse($Raw.Substring(2),[Globalization.NumberStyles]::AllowHexSpecifier,[Globalization.CultureInfo]::InvariantCulture,[ref]$value)
    }else{
        $valid=$Raw -cmatch '^(0|[1-9][0-9]{0,19})$'
        if($valid){$valid=[uint64]::TryParse($Raw,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$value)}
    }
    if(-not $valid -or $value -gt $Maximum){throw 'S5157_HOST_XML_UNSIGNED'}
}
function Assert-CngS5157V2HostXml {
    param([byte[]]$Bytes)
    $utf=New-Object Text.UTF8Encoding($false,$true);$text=$utf.GetString($Bytes)
    if($text.Length -eq 0 -or $text[0] -eq [char]0xFEFF -or $text -match '<!DOCTYPE|<!ENTITY'){throw 'S5157_HOST_XML_ENCODING_DTD'}
    $settings=New-Object Xml.XmlReaderSettings;$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=32768
    $reader=[Xml.XmlReader]::Create((New-Object IO.StringReader($text)),$settings)
    $doc=New-Object Xml.XmlDocument;$doc.XmlResolver=$null
    try{$doc.Load($reader)}finally{$reader.Dispose()}
    $ns=New-Object Xml.XmlNamespaceManager($doc.NameTable);$ns.AddNamespace('e','http://schemas.microsoft.com/win/2004/08/events/event')
    if($doc.DocumentElement.LocalName -cne 'Event' -or $doc.DocumentElement.NamespaceURI -cne 'http://schemas.microsoft.com/win/2004/08/events/event'){throw 'S5157_HOST_XML_ROOT'}
    foreach($path in @('/e:Event/e:System','/e:Event/e:EventData','/e:Event/e:System/e:Provider','/e:Event/e:System/e:EventID','/e:Event/e:System/e:Channel','/e:Event/e:System/e:TimeCreated','/e:Event/e:System/e:EventRecordID')){if(@($doc.SelectNodes($path,$ns)).Count -ne 1){throw 'S5157_HOST_XML_DUPLICATE_MISSING'}}
    $provider=$doc.SelectSingleNode('/e:Event/e:System/e:Provider',$ns)
    if($provider.GetAttribute('Name') -cne 'Microsoft-Windows-Security-Auditing' -or $provider.GetAttribute('Guid') -ine '{54849625-5478-4994-A5BA-3E3B0328C30D}' -or $doc.SelectSingleNode('/e:Event/e:System/e:EventID',$ns).InnerText -cne '5157' -or $doc.SelectSingleNode('/e:Event/e:System/e:Channel',$ns).InnerText -cne 'Security'){throw 'S5157_HOST_XML_IDENTITY'}
    $time=$doc.SelectSingleNode('/e:Event/e:System/e:TimeCreated',$ns).GetAttribute('SystemTime');[DateTime]$stamp=[DateTime]::MinValue
    if($time -cnotmatch '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$'){throw 'S5157_HOST_XML_TIME'}
    $base=$Matches[1];$fraction='';if($Matches.ContainsKey(2)){$fraction=$Matches[2]}
    if($fraction.Length -gt 7){if($fraction.Substring(7) -cnotmatch '^0+$'){throw 'S5157_HOST_XML_TIME_PRECISION'};$fraction=$fraction.Substring(0,7)}
    if(-not [DateTime]::TryParseExact(($base+'.'+$fraction.PadRight(7,'0')+'Z'),"yyyy-MM-ddTHH:mm:ss.fffffffZ",[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal),[ref]$stamp)){throw 'S5157_HOST_XML_TIME'}
    $ft=$stamp.ToFileTimeUtc();if($ft -lt 134383241287479678L -or $ft -gt 134383241289915855L){throw 'S5157_HOST_XML_WINDOW'}
    $id=$doc.SelectSingleNode('/e:Event/e:System/e:EventRecordID',$ns).InnerText;[uint64]$recordId=0
    Assert-CngS5157V2HostUnsigned $id ([uint64]::MaxValue)
    if(@($doc.SelectNodes('/e:Event/e:System/e:Execution',$ns)).Count -gt 1){throw 'S5157_HOST_XML_EXECUTION_DUPLICATE'}
    $execution=$doc.SelectSingleNode('/e:Event/e:System/e:Execution',$ns)
    if($null -ne $execution -and $execution.HasAttribute('ProcessID')){Assert-CngS5157V2HostUnsigned ($execution.GetAttribute('ProcessID')) ([uint32]::MaxValue)}
    $names=@{}
    foreach($data in @($doc.SelectNodes('/e:Event/e:EventData/*',$ns))){
        if($data.LocalName -cne 'Data' -or $data.NamespaceURI -cne $ns.LookupNamespace('e') -or -not $data.HasAttribute('Name')){throw 'S5157_HOST_XML_DATA'}
        $name=$data.GetAttribute('Name');if(-not $name -or $names.ContainsKey($name)){throw 'S5157_HOST_XML_DUPLICATE_DATA'}
        $value=$data.InnerText;$names[$name]=$value
        if($value.Length -gt 4096 -or $value -match '[\x00-\x1F\x7F]' -or $data.ChildNodes.Count -gt 1 -or ($data.ChildNodes.Count -eq 1 -and $data.FirstChild.NodeType -notin @([Xml.XmlNodeType]::Text,[Xml.XmlNodeType]::CDATA))){throw 'S5157_HOST_XML_DATA_TEXT'}
        if($name -ceq 'ProcessID'){Assert-CngS5157V2HostUnsigned $value ([uint32]::MaxValue) -Hex}
        elseif($name -cin @('SourcePort','DestPort')){Assert-CngS5157V2HostUnsigned $value 65535}
        elseif($name -ceq 'Protocol'){Assert-CngS5157V2HostUnsigned $value 255}
        elseif($name -cin @('FilterRTID','LayerRTID')){Assert-CngS5157V2HostUnsigned $value ([uint64]::MaxValue)}
        elseif($name -ceq 'Direction' -and $value -cnotmatch '^%%1459[23]$'){throw 'S5157_HOST_XML_DIRECTION'}
        elseif($name -ceq 'Application' -and -not $value){throw 'S5157_HOST_XML_APPLICATION'}
        elseif($name -cin @('SourceAddress','DestAddress')){$ip=$null;if(-not [Net.IPAddress]::TryParse($value,[ref]$ip)){throw 'S5157_HOST_XML_ADDRESS'}}
    }
    # EventData.ProcessID and System.Execution.ProcessID are never joined here.
}
function Assert-CngS5157V2HostMetadata {
    param($Metadata,$Files,[string]$Nonce,[string]$SourceSha256)
    Assert-CngS5157V2HostShape $Metadata @('Schema','Nonce','SourceSha256','Window','Diagnostic','GuestBefore','GuestAfter','PostGuestGuardPassed','SourceUnchanged','Provenance') 'METADATA'
    if($Metadata.Schema -isnot [string] -or $Metadata.Nonce -isnot [string] -or $Metadata.SourceSha256 -isnot [string] -or $Metadata.Schema -cne 'CNG_SECURITY5157_READER_DIAGNOSTIC_V2' -or $Metadata.Nonce -cne $Nonce -or $Metadata.SourceSha256 -cne $SourceSha256){throw 'S5157_HOST_METADATA_BINDING'}
    Assert-CngS5157V2HostWindow $Metadata.Window;Assert-CngS5157V2HostGuest $Metadata.GuestBefore
    if($null -ne $Metadata.GuestAfter){Assert-CngS5157V2HostGuest $Metadata.GuestAfter}
    foreach($key in @('PostGuestGuardPassed','SourceUnchanged')){if($Metadata[$key] -isnot [bool]){throw 'S5157_HOST_METADATA_BOOL'}}
    if($Metadata.PostGuestGuardPassed -and $null -eq $Metadata.GuestAfter){throw 'S5157_HOST_POST_GUARD_MISSING'}
    $p=$Metadata.Provenance
    Assert-CngS5157V2HostShape $p @('Kind','GuestSavedRenderedBytes','GuestSavedRenderedBytesTransported','IndependentGuestIdentityProved','ProcessIdentityProved','NoBlockProved','ProductionAuthorized','HardDeadline') 'PROVENANCE'
    if($p.Kind -isnot [string] -or $p.Kind -cne 'GUEST_SAVED_TOXML_UTF8_NO_BOM'){throw 'S5157_HOST_PROVENANCE_KIND'}
    Assert-CngS5157V2HostBool $p.GuestSavedRenderedBytes $true 'SAVED_BYTES'
    foreach($key in @('GuestSavedRenderedBytesTransported','IndependentGuestIdentityProved','ProcessIdentityProved','NoBlockProved','ProductionAuthorized','HardDeadline')){Assert-CngS5157V2HostBool $p[$key] $false $key}
    $d=$Metadata.Diagnostic
    Assert-CngS5157V2HostShape $d @('Settings','Runtime','ReaderCreateAttempted','ReaderCreated','BatchSize','ReadAttempts','CapturedBytes','ElapsedMs','Exhausted','Complete','Truncated','Malformed','TotalBudgetExceeded','ReadExceptionObserved','ExceptionPhase','FirstReadStartedElapsedMs','FirstReadFinishedElapsedMs','RequestedReadTimeoutMs','PrimaryError','CleanupErrors','Phases','Records') 'DIAGNOSTIC'
    $settings=[ordered]@{PerCallMaxMs=2000;TotalBudgetMs=3000;MaxAttempts=64;MaxRecords=64;MaxXmlBytes=32768;MaxTotalXmlBytes=524288;AutomaticRetry=$false;BatchSizeChanged=$false;HardDeadline=$false}
    Assert-CngS5157V2HostShape $d.Settings @($settings.Keys) 'SETTINGS'
    foreach($key in $settings.Keys){if($settings[$key] -is [bool]){Assert-CngS5157V2HostBool $d.Settings[$key] $false $key}elseif(-not (Test-CngS5157V2HostInteger $d.Settings[$key] $settings[$key] $settings[$key])){throw 'S5157_HOST_SETTINGS'}}
    Assert-CngS5157V2HostShape $d.Runtime @('PowerShellVersion','ClrVersion','EventLogReaderAssembly','EventLogReaderAssemblyVersion') 'RUNTIME'
    foreach($key in $d.Runtime.Keys){Assert-CngS5157V2HostString $d.Runtime[$key] 2048}
    foreach($key in @('ReaderCreateAttempted','ReaderCreated','Exhausted','Complete','Truncated','Malformed','TotalBudgetExceeded','ReadExceptionObserved')){if($d[$key] -isnot [bool]){throw 'S5157_HOST_DIAGNOSTIC_BOOL'}}
    if(-not (Test-CngS5157V2HostInteger $d.ReadAttempts 0 64) -or -not (Test-CngS5157V2HostInteger $d.CapturedBytes 0 524288) -or -not (Test-CngS5157V2HostInteger $d.ElapsedMs)){throw 'S5157_HOST_DIAGNOSTIC_NUMBERS'}
    if($null -ne $d.BatchSize -and -not (Test-CngS5157V2HostInteger $d.BatchSize 1 ([int]::MaxValue))){throw 'S5157_HOST_BATCH_SIZE'}
    foreach($key in @('FirstReadStartedElapsedMs','FirstReadFinishedElapsedMs')){if($null -ne $d[$key] -and -not (Test-CngS5157V2HostInteger $d[$key])){throw 'S5157_HOST_TIMING_TYPE'}}
    if($d.RequestedReadTimeoutMs -isnot [array] -or $d.RequestedReadTimeoutMs.Count -ne $d.ReadAttempts){throw 'S5157_HOST_READ_TIMEOUT_COUNT'}
    foreach($timeout in $d.RequestedReadTimeoutMs){if(-not (Test-CngS5157V2HostInteger $timeout 1 2000)){throw 'S5157_HOST_READ_TIMEOUT'}}
    if($d.CleanupErrors -isnot [array] -or $d.Phases -isnot [array] -or $d.Records -isnot [array] -or $d.Records.Count -gt 64 -or $d.Phases.Count -gt 1024){throw 'S5157_HOST_DIAGNOSTIC_ARRAYS'}
    if($null -ne $d.PrimaryError){Assert-CngS5157V2HostError $d.PrimaryError}
    foreach($errorValue in $d.CleanupErrors){Assert-CngS5157V2HostError $errorValue}
    if($null -ne $d.ExceptionPhase -and $d.ExceptionPhase -cnotin @('Create','BatchSize','Read','ToXml','Capture','Save','DisposeRecord','DisposeReader')){throw 'S5157_HOST_EXCEPTION_PHASE'}
    if($null -ne $d.PrimaryError -and $d.ExceptionPhase -cne $d.PrimaryError.Phase){throw 'S5157_HOST_PRIMARY_PHASE'}
    [long]$last=0;$readPhases=0;$phaseCounts=@{};$nullExhaustionBeforeBudget=$false
    foreach($phase in $d.Phases){
        Assert-CngS5157V2HostShape $phase @('Phase','BeforeMs','AfterMs') 'PHASE'
        if($phase.Phase -cnotin @('Create','BatchSize','Read','ToXml','Capture','Save','DisposeRecord','DisposeReader') -or -not (Test-CngS5157V2HostInteger $phase.BeforeMs $last) -or -not (Test-CngS5157V2HostInteger $phase.AfterMs $phase.BeforeMs $d.ElapsedMs)){throw 'S5157_HOST_PHASE_TIMING'}
        $last=$phase.AfterMs
        if(-not $phaseCounts.ContainsKey($phase.Phase)){$phaseCounts[$phase.Phase]=0};$phaseCounts[$phase.Phase]++
        if($phase.Phase -ceq 'Read'){
            if($phase.BeforeMs -ge 3000 -or $readPhases -ge $d.RequestedReadTimeoutMs.Count -or $d.RequestedReadTimeoutMs[$readPhases] -ne [Math]::Min(2000,(3000-$phase.BeforeMs))){throw 'S5157_HOST_TIMEOUT_BUDGET_BINDING'}
            if($readPhases -eq 0 -and ($d.FirstReadStartedElapsedMs -ne $phase.BeforeMs -or $d.FirstReadFinishedElapsedMs -ne $phase.AfterMs)){throw 'S5157_HOST_FIRST_READ_TIMING'}
            $readPhases++;$nullExhaustionBeforeBudget=($phase.AfterMs -lt 3000)
        }
    }
    if($readPhases -ne $d.ReadAttempts -or $d.ReadAttempts -lt $d.Records.Count -or ($d.ReaderCreated -and -not $d.ReaderCreateAttempted)){throw 'S5157_HOST_ATTEMPT_SEMANTICS'}
    if($d.TotalBudgetExceeded -ne ($d.ElapsedMs -ge 3000)){throw 'S5157_HOST_BUDGET_SEMANTICS'}
    if(($d.ReadExceptionObserved -ne ($null -ne $d.PrimaryError -and $d.PrimaryError.Phase -ceq 'Read')) -or ($null -eq $d.PrimaryError -and $null -ne $d.ExceptionPhase)){throw 'S5157_HOST_EXCEPTION_STATE'}
    if($d.ReadAttempts -gt 0 -and (-not $d.ReaderCreated -or $null -eq $d.BatchSize)){throw 'S5157_HOST_READ_WITHOUT_READER_BATCH'}
    if($d.ReadExceptionObserved -and ($null -eq $d.PrimaryError -or $d.PrimaryError.Phase -cne 'Read' -or $d.ReadAttempts -lt 1 -or $d.Exhausted)){throw 'S5157_HOST_READ_EXCEPTION_SEMANTICS'}
    [long]$captured=0;$index=0
    foreach($record in $d.Records){
        Assert-CngS5157V2HostShape $record @('Name','OriginalLength','Length','Sha256','RawSha256','Truncated','GuestReadbackVerified','ValidationErrors') 'RECORD'
        $name='record-'+$index.ToString('000')+'.xml';$index++
        if($record.Name -isnot [string] -or $record.Name -cne $name -or -not $Files.Contains($name)){throw 'S5157_HOST_RECORD_NAME'}
        if(-not (Test-CngS5157V2HostInteger $record.Length 0 32768) -or -not (Test-CngS5157V2HostInteger $record.OriginalLength $record.Length) -or $record.Truncated -isnot [bool]){throw 'S5157_HOST_RECORD_LENGTH'}
        Assert-CngS5157V2HostBool $record.GuestReadbackVerified $true 'READBACK'
        if($record.ValidationErrors -isnot [array]){throw 'S5157_HOST_VALIDATION_ERRORS'}
        foreach($errorText in $record.ValidationErrors){Assert-CngS5157V2HostString $errorText 1024}
        $bytes=$Files[$name]
        if($record.Length -ne $bytes.Length -or $record.Sha256 -isnot [string] -or $record.Sha256 -cne (Get-CngS5157V2HostHash $bytes)){throw 'S5157_HOST_RECORD_HASH'}
        if($record.Truncated){
            if($null -ne $record.RawSha256 -or -not $d.Truncated -or $record.OriginalLength -le $record.Length){throw 'S5157_HOST_TRUNCATED_RECORD'}
            $utf=New-Object Text.UTF8Encoding($false,$true);$null=$utf.GetString($bytes)
        }else{
            if($record.OriginalLength -ne $record.Length -or $record.RawSha256 -isnot [string] -or $record.RawSha256 -cne $record.Sha256){throw 'S5157_HOST_FULL_RECORD'}
            # A malformed observation remains recorded incomplete; unmarked XML
            # failures are rejected rather than silently accepted.
            try{Assert-CngS5157V2HostXml $bytes}catch{if(-not $d.Malformed -or $record.ValidationErrors.Count -eq 0 -or $d.Complete){throw}}
        }
        if($record.ValidationErrors.Count -gt 0 -and -not $d.Malformed){throw 'S5157_HOST_UNMARKED_MALFORMED'}
        $captured+=$bytes.Length
    }
    if($Files.Count -ne $d.Records.Count+1 -or $captured -ne $d.CapturedBytes){throw 'S5157_HOST_RECORD_FILE_CLOSURE'}
    if($d.Exhausted -and (-not $nullExhaustionBeforeBudget -or $d.ReadAttempts -ne $d.Records.Count+1 -or $d.ReadExceptionObserved)){throw 'S5157_HOST_EXHAUSTION_SEMANTICS'}
    $canComplete=($d.ReaderCreated -and $null -ne $d.BatchSize -and $d.ReaderCreateAttempted -and $d.Exhausted -and -not $d.Truncated -and -not $d.Malformed -and -not $d.TotalBudgetExceeded -and -not $d.ReadExceptionObserved -and $null -eq $d.PrimaryError -and $d.CleanupErrors.Count -eq 0 -and $Metadata.PostGuestGuardPassed -and $Metadata.SourceUnchanged)
    if($d.Complete -and -not $canComplete){throw 'S5157_HOST_COMPLETE_FALSE_PROMOTION'}
    if($d.Complete){
        foreach($key in @('Create','BatchSize','DisposeReader')){if(-not $phaseCounts.ContainsKey($key) -or $phaseCounts[$key] -ne 1){throw 'S5157_HOST_COMPLETE_PHASE_COUNT'}}
        foreach($key in @('ToXml','Capture','Save','DisposeRecord')){
            $count=if($phaseCounts.ContainsKey($key)){$phaseCounts[$key]}else{0}
            if($count -ne $d.Records.Count){throw 'S5157_HOST_COMPLETE_RECORD_PHASE_CLOSURE'}
        }
        $trace=@('Create','BatchSize')
        for($n=0;$n -lt $d.Records.Count;$n++){$trace+=@('Read','ToXml','Capture','Save','DisposeRecord')}
        $trace+=@('Read','DisposeReader')
        if($d.Phases.Count -ne $trace.Count){throw 'S5157_HOST_COMPLETE_PHASE_TRACE'}
        for($n=0;$n -lt $trace.Count;$n++){if($d.Phases[$n].Phase -cne $trace[$n]){throw 'S5157_HOST_COMPLETE_PHASE_ORDER'}}
    }
    return [ordered]@{FileCount=$Files.Count;XmlBytes=$captured;MetadataSha256=(Get-CngS5157V2HostHash $Files['metadata.json']);ReadAttempts=$d.ReadAttempts;CapturedBytes=$d.CapturedBytes;GuestReaderComplete=$d.Complete;Exhausted=$d.Exhausted;TotalBudgetExceeded=$d.TotalBudgetExceeded;ReadExceptionObserved=$d.ReadExceptionObserved;RecordCount=$d.Records.Count;PostGuestGuardPassed=$Metadata.PostGuestGuardPassed;GuestSourceUnchanged=$Metadata.SourceUnchanged}
}
function Read-CngS5157V2HostEnvelope {
    param([byte[]]$Raw,[string]$Nonce,[string]$SourceSha256)
    $value=ConvertFrom-CngS5157V2HostJson $Raw
    Assert-CngS5157V2HostShape $value @('Schema','Nonce','SourceSha256','Files','Finalization') 'ENVELOPE'
    if($value.Schema -isnot [string] -or $value.Nonce -isnot [string] -or $value.SourceSha256 -isnot [string] -or $value.Schema -cne 'CNG_SECURITY5157_READER_EXPORT_V2' -or $value.Nonce -cne $Nonce -or $value.SourceSha256 -cne $SourceSha256 -or $value.Files -isnot [array] -or $value.Files.Count -lt 1 -or $value.Files.Count -gt 65){throw 'S5157_HOST_ENVELOPE_BINDING'}
    $files=[ordered]@{};$xmlBytes=0;$index=0
    foreach($file in $value.Files){
        Assert-CngS5157V2HostShape $file @('Name','Length','Sha256','Base64') 'FILE'
        $expected=if($index -eq $value.Files.Count-1){'metadata.json'}else{'record-'+$index.ToString('000')+'.xml'};$index++
        if($file.Name -isnot [string] -or $file.Name -cne $expected -or $files.Contains($file.Name)){throw 'S5157_HOST_FILENAME_ORDER_DUPLICATE'}
        $cap=if($file.Name -ceq 'metadata.json'){262144}else{32768}
        if(-not (Test-CngS5157V2HostInteger $file.Length 0 $cap) -or $file.Sha256 -isnot [string] -or $file.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or $file.Base64 -isnot [string] -or $file.Base64.Length -gt ([int][Math]::Ceiling($cap/3.0)*4)){throw 'S5157_HOST_FILE_DESCRIPTOR'}
        $bytes=[Convert]::FromBase64String($file.Base64)
        if([Convert]::ToBase64String($bytes) -cne $file.Base64 -or $bytes.Length -ne $file.Length -or (Get-CngS5157V2HostHash $bytes) -cne $file.Sha256){throw 'S5157_HOST_FILE_BYTES'}
        $files.Add($file.Name,$bytes);if($file.Name -cne 'metadata.json'){$xmlBytes+=$bytes.Length}
    }
    if($xmlBytes -gt 524288){throw 'S5157_HOST_XML_TOTAL_BOUND'}
    $metadata=ConvertFrom-CngS5157V2HostJson $files['metadata.json'] 262144
    $summary=Assert-CngS5157V2HostMetadata $metadata $files $Nonce $SourceSha256
    $final=$value.Finalization
    Assert-CngS5157V2HostShape $final @('ObservedElapsedMs','TotalBudgetExceeded','ReaderCompleteAfterExport','HardDeadline') 'FINALIZATION'
    if(-not (Test-CngS5157V2HostInteger $final.ObservedElapsedMs $metadata.Diagnostic.ElapsedMs)){throw 'S5157_HOST_FINALIZATION_TIME'}
    Assert-CngS5157V2HostBool $final.TotalBudgetExceeded ($final.ObservedElapsedMs -ge 3000) 'FINALIZATION_BUDGET'
    Assert-CngS5157V2HostBool $final.ReaderCompleteAfterExport ($metadata.Diagnostic.Complete -and $final.ObservedElapsedMs -lt 3000) 'FINALIZATION_COMPLETE'
    Assert-CngS5157V2HostBool $final.HardDeadline $false 'FINALIZATION_HARD_DEADLINE'
    $summary.Add('Finalization',$final)
    return [pscustomobject]@{Files=$files;Metadata=$metadata;Summary=$summary}
}
function Assert-CngS5157V2HostNoReparse {
    param([string]$Path)
    $cursor=[IO.Path]::GetFullPath($Path)
    while($cursor){
        if(Test-Path -LiteralPath $cursor){if(((Get-Item -LiteralPath $cursor -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'S5157_HOST_REPARSE'}}
        $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
    }
}
function Write-CngS5157V2HostNewBytes {
    param([string]$Path,[byte[]]$Bytes)
    Assert-CngS5157V2HostNoReparse $Path
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    Assert-CngS5157V2HostNoReparse $Path
    $actual=[IO.File]::ReadAllBytes($Path)
    if($actual.Length -ne $Bytes.Length -or (Get-CngS5157V2HostHash $actual) -cne (Get-CngS5157V2HostHash $Bytes)){throw 'S5157_HOST_NEW_FILE_READBACK'}
}
function Write-CngS5157V2HostNewJson {
    param([string]$Path,$Value)
    Write-CngS5157V2HostNewBytes $Path ([Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Depth 64 -Compress)))
}
function Save-CngS5157V2HostEnvelope {
    param([byte[]]$Raw,[string]$Nonce,[string]$SourceSha256,[string]$RawPath,[string]$Destination)
    # Raw transport encoding is preserved before the first parser or decoder.
    Write-CngS5157V2HostNewBytes $RawPath $Raw
    $validated=Read-CngS5157V2HostEnvelope $Raw $Nonce $SourceSha256
    Assert-CngS5157V2HostNoReparse $Destination
    $reservation=[IO.File]::Open($Destination+'.reservation',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{
        if(Test-Path -LiteralPath $Destination){throw 'S5157_HOST_EXPORT_DIRECTORY_EXISTS'}
        $null=[IO.Directory]::CreateDirectory($Destination);Assert-CngS5157V2HostNoReparse $Destination
        foreach($name in $validated.Files.Keys){Write-CngS5157V2HostNewBytes (Join-Path $Destination $name) $validated.Files[$name]}
    }finally{$reservation.Dispose()}
    return $validated.Summary
}
function Assert-CngS5157V2HostDescriptor {
    param($Value,[long]$Maximum=67108864,[switch]$AllowEmpty)
    $minimum=if($AllowEmpty){0}else{1}
    Assert-CngS5157V2HostShape $Value @('Path','Length','Sha256') 'DESCRIPTOR'
    if($Value.Path -isnot [string] -or [string]::IsNullOrWhiteSpace($Value.Path) -or -not [IO.Path]::IsPathRooted($Value.Path) -or [IO.Path]::GetFullPath($Value.Path) -cne $Value.Path -or -not (Test-CngS5157V2HostInteger $Value.Length $minimum $Maximum) -or $Value.Sha256 -isnot [string] -or $Value.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'S5157_HOST_DESCRIPTOR'}
}
function Open-CngS5157V2HostPin {
    param($Descriptor,$Pins,$Paths,[switch]$AllowEmpty)
    Assert-CngS5157V2HostDescriptor $Descriptor -AllowEmpty:$AllowEmpty
    $key=$Descriptor.Path.ToUpperInvariant()
    if($Paths.Contains($key)){
        $old=$Paths[$key]
        if($old.Length -ne $Descriptor.Length -or $old.Sha256 -cne $Descriptor.Sha256 -or $old.Path -cne $Descriptor.Path){throw 'S5157_HOST_CONFLICTING_PIN'}
        return $null
    }
    Assert-CngS5157V2HostNoReparse $Descriptor.Path
    $stream=[IO.File]::Open($Descriptor.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -ne $Descriptor.Length){throw 'S5157_HOST_PIN_LENGTH'}
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$hash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}finally{$sha.Dispose()}
        if($hash -cne $Descriptor.Sha256){throw 'S5157_HOST_PIN_HASH'}
        $stream.Position=0;$Pins.Add([pscustomobject]@{Descriptor=$Descriptor;Stream=$stream});$Paths.Add($key,$Descriptor)
    }catch{$stream.Dispose();throw}
}
function Assert-CngS5157V2HostPins {
    param($Pins)
    foreach($pin in $Pins){
        Assert-CngS5157V2HostNoReparse $pin.Descriptor.Path
        $pin.Stream.Position=0;$sha=[Security.Cryptography.SHA256]::Create()
        try{$hash=[BitConverter]::ToString($sha.ComputeHash($pin.Stream)).Replace('-','')}finally{$sha.Dispose()}
        if($pin.Stream.Length -ne $pin.Descriptor.Length -or $hash -cne $pin.Descriptor.Sha256 -or (Get-FileHash -LiteralPath $pin.Descriptor.Path -Algorithm SHA256 -ErrorAction Stop).Hash -cne $hash){throw 'S5157_HOST_SOURCE_CLOSURE_CHANGED'}
        $pin.Stream.Position=0
    }
}
function Assert-CngS5157V2HostOperation {
    param($Value)
    Assert-CngS5157V2HostShape $Value @('Schema','ActionId','Nonce','VmId','ExpectedGuestSid','SourceRevision','HostSource','GuestSource','Request','SourceManifest','HistoryManifest','AutomaticRetry','NoProduction','NoHostAuditNetworkClashChange') 'OPERATION'
    if($Value.Schema -isnot [string] -or $Value.VmId -isnot [string] -or $Value.ExpectedGuestSid -isnot [string] -or $Value.Schema -cne 'CNG_SECURITY5157_READER_HOST_OPERATION_V2' -or $Value.ActionId -isnot [string] -or $Value.ActionId -cnotmatch '^[0-9]{3}$' -or $Value.ActionId -cin @('037','038') -or $Value.Nonce -isnot [string] -or $Value.Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Value.VmId -cne '4fd64c9b-5e10-401a-a834-d3996200e315' -or $Value.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or $Value.SourceRevision -isnot [string] -or $Value.SourceRevision -cnotmatch '^[a-f0-9]{40}$'){throw 'S5157_HOST_OPERATION_BINDING'}
    Assert-CngS5157V2HostBool $Value.AutomaticRetry $false 'RETRY';Assert-CngS5157V2HostBool $Value.NoProduction $true 'NO_PRODUCTION';Assert-CngS5157V2HostBool $Value.NoHostAuditNetworkClashChange $true 'NO_HOST_CHANGE'
    foreach($key in @('HostSource','GuestSource')){Assert-CngS5157V2HostDescriptor $Value[$key] 131072}
    Assert-CngS5157V2HostDescriptor $Value.Request 8192
    foreach($key in @('SourceManifest','HistoryManifest')){Assert-CngS5157V2HostDescriptor $Value[$key] 1048576}
    $source=(Get-Command Invoke-CngS5157V2Host -CommandType Function -ErrorAction Stop).ScriptBlock.File
    if([string]::IsNullOrWhiteSpace($source) -or $Value.HostSource.Path -cne [IO.Path]::GetFullPath($source) -or [IO.Path]::GetFileName($Value.GuestSource.Path) -cne 'A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1'){throw 'S5157_HOST_SOURCE_PATH_BINDING'}
    $seen=@{}
    foreach($key in @('HostSource','GuestSource','Request','SourceManifest','HistoryManifest')){$path=$Value[$key].Path.ToUpperInvariant();if($seen.ContainsKey($path)){throw 'S5157_HOST_OPERATION_DUPLICATE_PATH'};$seen[$path]=$true}
}
function Open-CngS5157V2HostManifests {
    param($Operation,$Pins,$Paths)
    [long]$total=0
    foreach($kind in @('SourceManifest','HistoryManifest')){
        $manifest=ConvertFrom-CngS5157V2HostJson ([IO.File]::ReadAllBytes($Operation[$kind].Path)) 1048576
        Assert-CngS5157V2HostShape $manifest @('Schema','Files') 'MANIFEST'
        $schema=if($kind -ceq 'SourceManifest'){'CNG_SECURITY5157_READER_SOURCE_MANIFEST_V2'}else{'CNG_SECURITY5157_READER_HISTORY_MANIFEST_V2'}
        if($manifest.Schema -isnot [string] -or $manifest.Schema -cne $schema -or $manifest.Files -isnot [array] -or $manifest.Files.Count -lt 2 -or $manifest.Files.Count -gt 4096){throw 'S5157_HOST_MANIFEST'}
        $seen=@{}
        foreach($descriptor in $manifest.Files){
            Assert-CngS5157V2HostDescriptor $descriptor -AllowEmpty:($kind -ceq 'HistoryManifest');$key=$descriptor.Path.ToUpperInvariant()
            if($seen.ContainsKey($key)){throw 'S5157_HOST_MANIFEST_DUPLICATE'};$seen[$key]=$descriptor
            $total+=$descriptor.Length;if($total -gt 268435456L){throw 'S5157_HOST_CLOSURE_BOUND'}
            $null=Open-CngS5157V2HostPin $descriptor $Pins $Paths -AllowEmpty:($kind -ceq 'HistoryManifest')
        }
        if($kind -ceq 'SourceManifest'){
            foreach($key in @('HostSource','GuestSource')){
                $descriptor=$Operation[$key];$path=$descriptor.Path.ToUpperInvariant()
                if(-not $seen.ContainsKey($path) -or $seen[$path].Path -cne $descriptor.Path -or $seen[$path].Length -ne $descriptor.Length -or $seen[$path].Sha256 -cne $descriptor.Sha256){throw 'S5157_HOST_SOURCE_MANIFEST_BINDING'}
            }
        }
    }
}
function ConvertTo-CngS5157V2HostMemory {
    param($Value)
    return [ordered]@{Startup=[long]$Value.Startup;Minimum=[long]$Value.Minimum;Maximum=[long]$Value.Maximum;DynamicMemoryEnabled=[bool]$Value.DynamicMemoryEnabled;Buffer=[int]$Value.Buffer;Priority=[int]$Value.Priority}
}
function Assert-CngS5157V2HostMemory {
    param($Value,[long]$Startup=4294967296L)
    Assert-CngS5157V2HostShape $Value @('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority') 'MEMORY'
    $expected=@{Startup=$Startup;Minimum=536870912L;Maximum=1099511627776L;Buffer=20;Priority=50}
    foreach($key in $expected.Keys){if(-not (Test-CngS5157V2HostInteger $Value[$key] $expected[$key] $expected[$key])){throw ('S5157_HOST_MEMORY_'+$key)}}
    Assert-CngS5157V2HostBool $Value.DynamicMemoryEnabled $false 'DYNAMIC_MEMORY'
}
function Assert-CngS5157V2HostExactVm {
    param([string]$RequiredState,[switch]$AllowContainmentState)
    if(($RequiredState -cnotin @('Off','Running') -and -not $AllowContainmentState) -or $RequiredState -cnotmatch '^[A-Za-z]{2,32}$'){throw 'S5157_HOST_VM_STATE_ARGUMENT'}
    $vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
    $vm=Get-VM -Id $vmId -ErrorAction Stop
    $drives=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
    $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $old=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldSnapshots=@(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $oldConnected=@(Get-VMNetworkAdapter -VM $old -ErrorAction Stop | Where-Object{-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if([string]$vm.Id -cne [string]$vmId -or $vm.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        [string]$vm.State -cne $RequiredState -or $adapters.Count -ne 0 -or $drives.Count -ne 1 -or
        -not [string]::Equals([string]$drives[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or
        $dvd.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or
        $snapshots.Count -ne 1 -or [string]$snapshots[0].Id -cne 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f' -or
        $snapshots[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or [string]$old.State -cne 'Off' -or
        $oldSnapshots.Count -ne 1 -or [string]$oldSnapshots[0].Id -cne 'ab477f2d-9128-49e1-925b-4986a78e5d5b' -or
        $oldConnected.Count -ne 0){throw 'S5157_HOST_EXACT_VM_ISOLATION_CHANGED'}
    return [ordered]@{VmId=[string]$vmId;Name=$vm.Name;State=[string]$vm.State;Adapters=$adapters.Count;Disk=[string]$drives[0].Path;CheckpointId=[string]$snapshots[0].Id;OriginalState=[string]$old.State;OriginalCheckpointId=[string]$oldSnapshots[0].Id;Utc=[DateTime]::UtcNow.ToString('o')}
}
# Pure transaction shared with the remote wrapper by passing this pinned HOST
# function's text. Its Execute callback invokes the original Guest file path.
function Invoke-CngS5157V2HostPolicyTransaction {
    param([Collections.IDictionary]$Backend)
    foreach($key in @('Observe','SetProcess','SetEnvironment','Execute')){if(-not $Backend.Contains($key) -or $Backend[$key] -isnot [scriptblock]){throw 'S5157_HOST_POLICY_BACKEND'}}
    $before=& $Backend.Observe
    $after=$null;$required=$false;$restored=$false;$unchanged=$false;$primary=$null;$raw=$null
    $errors=New-Object 'Collections.Generic.List[string]'
    try{
        if($before.Persistent.MachinePolicy -cne 'Undefined' -or $before.Persistent.UserPolicy -cne 'Undefined'){throw 'S5157_GUEST_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW'}
        $required=$true;& $Backend.SetProcess 'Bypass' | Out-Null
        $during=& $Backend.Observe
        if($during.Process -cne 'Bypass' -or $during.Effective -cne 'Bypass'){throw 'S5157_GUEST_PROCESS_POLICY_NOT_EFFECTIVE'}
        $raw=& $Backend.Execute
        if($raw -isnot [string]){throw 'S5157_GUEST_EXPECTED_ONE_RAW_JSON_STRING'}
    }catch{$primary=[string]$_.Exception.Message}
    finally{
        if($required){
            try{& $Backend.SetProcess $before.Process | Out-Null}catch{$errors.Add('PROCESS_POLICY_RESTORE_SET:'+ $_.Exception.Message)}
            try{& $Backend.SetEnvironment $before.Environment | Out-Null}catch{$errors.Add('PROCESS_POLICY_RESTORE_ENVIRONMENT:'+ $_.Exception.Message)}
        }
        try{
            $after=& $Backend.Observe
            $restored=($after.Process -ceq $before.Process -and $after.Effective -ceq $before.Effective -and $after.Environment -ceq $before.Environment)
            if(-not $restored){throw 'S5157_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED'}
        }catch{$errors.Add('PROCESS_POLICY_RESTORE_VERIFY:'+ $_.Exception.Message)}
        try{
            if($null -eq $after){throw 'S5157_GUEST_POLICY_AFTER_UNAVAILABLE'}
            foreach($scope in @('MachinePolicy','UserPolicy','CurrentUser','LocalMachine')){if($after.Persistent[$scope] -cne $before.Persistent[$scope]){throw 'S5157_GUEST_PERSISTENT_POLICY_CHANGED'}}
            $unchanged=$true
        }catch{$errors.Add('PERSISTENT_POLICY_VERIFY:'+ $_.Exception.Message)}
    }
    $policy=[ordered]@{BeforeProcess=$before.Process;BeforeEffective=$before.Effective;BeforeEnvironment=$before.Environment;BeforePersistent=$before.Persistent;AfterProcess=$null;AfterEffective=$null;AfterEnvironment=$null;AfterPersistent=$null;RestoreRequired=$required;Restored=$restored;PersistentUnchanged=$unchanged}
    if($null -ne $after){$policy.AfterProcess=$after.Process;$policy.AfterEffective=$after.Effective;$policy.AfterEnvironment=$after.Environment;$policy.AfterPersistent=$after.Persistent}
    return [pscustomobject]@{RawJson=$raw;PrimaryError=$primary;CleanupErrors=$errors.ToArray();ProcessExecutionPolicy=$policy}
}
function Assert-CngS5157V2HostPolicy {
    param($Value)
    Assert-CngS5157V2HostShape $Value @('BeforeProcess','BeforeEffective','BeforeEnvironment','BeforePersistent','AfterProcess','AfterEffective','AfterEnvironment','AfterPersistent','RestoreRequired','Restored','PersistentUnchanged') 'EXECUTION_POLICY'
    $allowed=@('Undefined','Restricted','AllSigned','RemoteSigned','Unrestricted','Bypass','Default')
    foreach($key in @('BeforeProcess','BeforeEffective','AfterProcess','AfterEffective')){if($Value[$key] -isnot [string] -or $Value[$key] -cnotin $allowed){throw 'S5157_HOST_POLICY_VALUE'}}
    foreach($key in @('BeforeEnvironment','AfterEnvironment')){Assert-CngS5157V2HostString $Value[$key] 64 -AllowNull}
    foreach($key in @('BeforePersistent','AfterPersistent')){Assert-CngS5157V2HostShape $Value[$key] @('MachinePolicy','UserPolicy','CurrentUser','LocalMachine') 'PERSISTENT_POLICY';foreach($scope in $Value[$key].Keys){if($Value[$key][$scope] -isnot [string] -or $Value[$key][$scope] -cnotin $allowed){throw 'S5157_HOST_PERSISTENT_POLICY_VALUE'}}}
    foreach($key in @('RestoreRequired','Restored','PersistentUnchanged')){Assert-CngS5157V2HostBool $Value[$key] $true $key}
    if($Value.BeforePersistent.MachinePolicy -cne 'Undefined' -or $Value.BeforePersistent.UserPolicy -cne 'Undefined' -or $Value.BeforeProcess -cne $Value.AfterProcess -or $Value.BeforeEffective -cne $Value.AfterEffective -or $Value.BeforeEnvironment -cne $Value.AfterEnvironment){throw 'S5157_HOST_EXECUTION_POLICY_UNRESTORED'}
    foreach($scope in $Value.BeforePersistent.Keys){if($Value.BeforePersistent[$scope] -cne $Value.AfterPersistent[$scope]){throw 'S5157_HOST_PERSISTENT_POLICY_CHANGED'}}
}
function Get-CngS5157V2HostGuestDispatchScript {
    return {
        param([string]$SourceBase64,[long]$SourceLength,[string]$SourceHash,[string]$RequestBase64,[string]$Nonce,[string]$Sid,[string]$PolicyFunctionText)
        Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
        function Get-DispatchHash([byte[]]$Bytes){$sha=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','')}finally{$sha.Dispose()}}
        function Assert-DispatchAncestors([string]$Path){
            $cursor=$Path
            while($cursor){if(Test-Path -LiteralPath $cursor){if(((Get-Item -LiteralPath $cursor -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'S5157_GUEST_SOURCE_REPARSE'}};$next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next}
        }
        function Initialize-DispatchSourceDirectory {
            param([string]$Root)
            $parent=[IO.Path]::GetDirectoryName($Root)
            # A fresh Guest may not have CDKTemp. Validate ancestors before and
            # after creating only the shared parent, then burn this nonce once.
            Assert-DispatchAncestors $Root
            if(Test-Path -LiteralPath $parent){
                if(-not (Get-Item -LiteralPath $parent -Force -ErrorAction Stop).PSIsContainer){throw 'S5157_GUEST_SOURCE_PARENT_NOT_DIRECTORY'}
            }
            $null=[IO.Directory]::CreateDirectory($parent)
            Assert-DispatchAncestors $Root
            if(-not (Get-Item -LiteralPath $parent -Force -ErrorAction Stop).PSIsContainer){throw 'S5157_GUEST_SOURCE_PARENT_NOT_DIRECTORY'}
            $reservation=[IO.File]::Open($Root+'.reservation',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{
                if(Test-Path -LiteralPath $Root){throw 'S5157_GUEST_SOURCE_STAGE_EXISTS'}
                $null=[IO.Directory]::CreateDirectory($Root)
                Assert-DispatchAncestors $Root
                if(-not (Get-Item -LiteralPath $Root -Force -ErrorAction Stop).PSIsContainer){throw 'S5157_GUEST_SOURCE_STAGE_NOT_DIRECTORY'}
            }finally{$reservation.Dispose()}
        }
        function Write-DispatchBytes([string]$Path,[byte[]]$Bytes){
            $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
            $actual=[IO.File]::ReadAllBytes($Path)
            if($actual.Length -ne $Bytes.Length -or (Get-DispatchHash $actual) -cne (Get-DispatchHash $Bytes)){throw 'S5157_GUEST_SOURCE_READBACK'}
        }
        $primary=$null;$cleanup=New-Object 'Collections.Generic.List[string]';$raw=$null;$policy=$null;$sourceUnchanged=$false;$sourcePin=$null;$requestPin=$null
        try{
            if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $SourceHash -cnotmatch '^[A-F0-9]{64}$' -or $SourceLength -lt 1 -or $SourceLength -gt 131072 -or $Sid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001'){throw 'S5157_GUEST_DISPATCH_BINDING'}
            $system=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop;$os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
            try{
                $principal=New-Object Security.Principal.WindowsPrincipal($identity)
                if([string]$identity.User.Value -cne $Sid -or -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'S5157_GUEST_DISPATCH_TOKEN'}
            }finally{$identity.Dispose()}
            if([string]$system.Manufacturer -cne 'Microsoft Corporation' -or [string]$system.Model -cne 'Virtual Machine' -or $env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or [string]$os.BuildNumber -cne '26300' -or @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or [TimeZoneInfo]::Local.Id -cne 'China Standard Time'){throw 'S5157_GUEST_DISPATCH_FACTS'}
            $sourceBytes=[Convert]::FromBase64String($SourceBase64);$requestBytes=[Convert]::FromBase64String($RequestBase64)
            if($sourceBytes.Length -ne $SourceLength -or (Get-DispatchHash $sourceBytes) -cne $SourceHash -or $requestBytes.Length -lt 1 -or $requestBytes.Length -gt 8192){throw 'S5157_GUEST_UPLOAD_BYTES'}
            $utf=New-Object Text.UTF8Encoding($false,$true);$requestText=$utf.GetString($requestBytes)
            $root='C:\CDKTemp\CNG-Security5157-Reader-V2-'+$Nonce+'-source'
            Initialize-DispatchSourceDirectory $root
            $sourcePath=Join-Path $root 'A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1';$requestPath=Join-Path $root 'request.json'
            Write-DispatchBytes $sourcePath $sourceBytes;Write-DispatchBytes $requestPath $requestBytes
            $sourcePin=[IO.File]::Open($sourcePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $requestPin=[IO.File]::Open($requestPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $policyBackend=@{
                Observe={
                    $persistent=[ordered]@{}
                    foreach($scope in @('MachinePolicy','UserPolicy','CurrentUser','LocalMachine')){$persistent[$scope]=[string](Get-ExecutionPolicy -Scope $scope -ErrorAction Stop)}
                    return [ordered]@{Process=[string](Get-ExecutionPolicy -Scope Process -ErrorAction Stop);Effective=[string](Get-ExecutionPolicy -ErrorAction Stop);Environment=[Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process');Persistent=$persistent}
                }
                SetProcess={param($Value) Set-ExecutionPolicy -Scope Process -ExecutionPolicy $Value -Force -ErrorAction Stop}
                SetEnvironment={param($Value) [Environment]::SetEnvironmentVariable('PSExecutionPolicyPreference',$Value,'Process')}
                Execute={
                    # Execute the original pinned file entry. Its functions retain
                    # ScriptBlock.File; no source text import replaces that path.
                    & $sourcePath -ExecuteFixedOperation -RequestJson $requestText -ExpectedSourceSha256 $SourceHash
                }
            }
            # Only the pure policy helper from the pinned HOST is reconstructed;
            # Guest reader functions are always loaded by their original file.
            $transaction=& ([scriptblock]::Create($PolicyFunctionText)) -Backend $policyBackend
            $raw=$transaction.RawJson;$policy=$transaction.ProcessExecutionPolicy;$primary=$transaction.PrimaryError
            foreach($errorText in $transaction.CleanupErrors){$cleanup.Add([string]$errorText)}
            Assert-DispatchAncestors $root
            $sourceUnchanged=((Get-DispatchHash ([IO.File]::ReadAllBytes($sourcePath))) -ceq $SourceHash -and (Get-DispatchHash ([IO.File]::ReadAllBytes($requestPath))) -ceq (Get-DispatchHash $requestBytes))
            if(-not $sourceUnchanged){throw 'S5157_GUEST_SOURCE_CHANGED'}
        }catch{if($null -eq $primary){$primary=[string]$_.Exception.Message}else{$cleanup.Add('GUEST_DISPATCH:'+ $_.Exception.Message)}}
        finally{
            foreach($pin in @($requestPin,$sourcePin)){if($null -ne $pin){try{$pin.Dispose()}catch{$cleanup.Add('GUEST_PIN_RELEASE:'+ $_.Exception.Message)}}}
        }
        $value=[ordered]@{Schema='CNG_SECURITY5157_READER_DISPATCH_V2';Nonce=$Nonce;RawJson=$raw;SourceSha256=$SourceHash;SourceUnchanged=$sourceUnchanged;PrimaryError=$primary;CleanupErrors=$cleanup.ToArray();ProcessExecutionPolicy=$policy}
        $json=$value|ConvertTo-Json -Depth 64 -Compress
        if([Text.Encoding]::UTF8.GetByteCount($json) -gt 4194304){throw 'S5157_GUEST_DISPATCH_RETURN_BOUND'}
        return [string]$json
    }
}
function New-CngS5157V2HostWindowsBackend {
    param([Management.Automation.PSCredential]$Credential)
    if($null -eq $Credential){throw 'S5157_HOST_CREDENTIAL_REQUIRED_NO_PROMPT'}
    $pending=New-Object 'Collections.Generic.List[object]'
    $guardCommand=Get-Command Assert-CngS5157V2HostExactVm -CommandType Function
    $memoryCommand=Get-Command ConvertTo-CngS5157V2HostMemory -CommandType Function
    $dispatchScript=Get-CngS5157V2HostGuestDispatchScript
    $policyFunctionText=(Get-Command Invoke-CngS5157V2HostPolicyTransaction -CommandType Function).ScriptBlock.ToString()
    $backend=[ordered]@{
        Guard={param($State) & $guardCommand $State}.GetNewClosure()
        ReadMemory={& $memoryCommand (Get-VMMemory -VM (Get-VM -Id ([guid]'4fd64c9b-5e10-401a-a834-d3996200e315') -ErrorAction Stop) -ErrorAction Stop)}.GetNewClosure()
        FreeKiB={return [long](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).FreePhysicalMemory}
        SetStartup={param([long]$Bytes) Set-VMMemory -VM (Get-VM -Id ([guid]'4fd64c9b-5e10-401a-a834-d3996200e315') -ErrorAction Stop) -StartupBytes $Bytes -ErrorAction Stop}
        Start={
            $vm=Get-VM -Id ([guid]'4fd64c9b-5e10-401a-a834-d3996200e315') -ErrorAction Stop
            Start-VM -VM $vm -Confirm:$false -ErrorAction Stop|Out-Null
            $null=Wait-VM -VM $vm -For Heartbeat -Timeout 60 -ErrorAction Stop
        }
        Dispatch={
            param($Operation,[byte[]]$GuestBytes,[byte[]]$RequestBytes)
            $job=Invoke-Command -VMId ([guid]$Operation.VmId) -Credential $Credential -AsJob -ScriptBlock $dispatchScript -ArgumentList ([Convert]::ToBase64String($GuestBytes)),$GuestBytes.Length,$Operation.GuestSource.Sha256,([Convert]::ToBase64String($RequestBytes)),$Operation.Nonce,$Operation.ExpectedGuestSid,$policyFunctionText -ErrorAction Stop
            $pending.Add($job)
            if($null -eq (Wait-Job -Job $job -Timeout 30 -ErrorAction Stop)){throw 'S5157_HOST_REMOTE_SOFTWARE_WAIT_TIMEOUT'}
            if([string]$job.State -cne 'Completed'){throw 'S5157_HOST_REMOTE_NONCOMPLETED'}
            $returned=@(Receive-Job -Job $job -ErrorAction Stop)
            if($returned.Count -ne 1 -or $returned[0] -isnot [string]){throw 'S5157_HOST_EXPECTED_ONE_DISPATCH_JSON_STRING'}
            $dispatch=[string]$returned[0]
            Remove-Job -Job $job -Force -ErrorAction Stop;$null=$pending.Remove($job)
            return $dispatch
        }.GetNewClosure()
        NormalOff={
            $null=& $guardCommand 'Running'
            $job=Stop-VM -VM (Get-VM -Id ([guid]'4fd64c9b-5e10-401a-a834-d3996200e315') -ErrorAction Stop) -AsJob -Confirm:$false -ErrorAction Stop
            $pending.Add($job)
            if($null -eq (Wait-Job -Job $job -Timeout 45 -ErrorAction Stop)){throw 'S5157_HOST_NORMAL_OFF_SOFTWARE_TIMEOUT'}
            if([string]$job.State -cne 'Completed'){
                $reason=$job.JobStateInfo.Reason
                $detail=if($null -ne $reason){$reason.GetType().FullName+':'+$reason.Message}else{'JOB_REASON_UNAVAILABLE'}
                throw ('S5157_HOST_NORMAL_OFF_NONCOMPLETED:'+ [string]$job.State+':'+$detail)
            }
            $null=Receive-Job -Job $job -ErrorAction Stop
            $null=& $guardCommand 'Off'
            Remove-Job -Job $job -Force -ErrorAction Stop;$null=$pending.Remove($job)
        }.GetNewClosure()
        EmergencyOff={
            $vm=Get-VM -Id ([guid]'4fd64c9b-5e10-401a-a834-d3996200e315') -ErrorAction Stop
            $null=& $guardCommand ([string]$vm.State) -AllowContainmentState
            if([string]$vm.State -cne 'Off'){
                $job=Stop-VM -VM $vm -TurnOff -Force -Confirm:$false -AsJob -ErrorAction Stop;$pending.Add($job)
                if($null -eq (Wait-Job -Job $job -Timeout 15 -ErrorAction Stop)){throw 'S5157_HOST_EMERGENCY_OFF_SOFTWARE_TIMEOUT'}
                if([string]$job.State -cne 'Completed'){
                    $reason=$job.JobStateInfo.Reason
                    $detail=if($null -ne $reason){$reason.GetType().FullName+':'+$reason.Message}else{'JOB_REASON_UNAVAILABLE'}
                    throw ('S5157_HOST_EMERGENCY_OFF_NONCOMPLETED:'+ [string]$job.State+':'+$detail)
                }
                $null=Receive-Job -Job $job -ErrorAction Stop
                Remove-Job -Job $job -Force -ErrorAction Stop;$null=$pending.Remove($job)
            }
            $null=& $guardCommand 'Off'
        }.GetNewClosure()
        CleanupJobs={
            # VM Off is independently observed before this cleanup. A remote
            # timeout is retained as a primary error; stopping jobs cannot make
            # that observation accepted. Never wait for unknown cancellation.
            $errors=New-Object 'Collections.Generic.List[string]'
            foreach($job in @($pending.ToArray())){
                try{
                    if([string]$job.State -cnotin @('Completed','Failed','Stopped')){throw 'S5157_HOST_PENDING_JOB_NONTERMINAL'}
                    Remove-Job -Job $job -Force -ErrorAction Stop;$null=$pending.Remove($job)
                }catch{$errors.Add([string]$_.Exception.Message)}
            }
            if($errors.Count){throw ($errors.ToArray() -join '|')}
        }.GetNewClosure()
    }
    return $backend
}
function Invoke-CngS5157V2Host {
    [CmdletBinding()]
    param([switch]$ExecuteFixedOperation,[string]$OperationPath,[string]$ExpectedOperationSha256,[long]$ExpectedOperationLength,[string]$ControlRoot,[Management.Automation.PSCredential]$Credential,[Collections.IDictionary]$Backend)
    if(-not $ExecuteFixedOperation){return}
    $pins=New-Object 'Collections.Generic.List[object]';$paths=[ordered]@{};$cleanup=New-Object 'Collections.Generic.List[string]'
    $operation=$null;$tag=$null;$primary=$null;$before=$null;$during=$null;$after=$null;$guardBefore=$null;$guardAfter=$null;$dispatch=$null;$policy=$null;$export=$null
    $memoryTouched=$false;$startAttempted=$false;$offConfirmed=$false;$memoryRestored=$false;$emergency=$false;$closureUnchanged=$false;$rawSaved=$false;$dispatchAttempted=$false;$dispatchCompleted=$false;$receipt=$null
    try{
        if($ExpectedOperationSha256 -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedOperationLength -lt 1 -or $ExpectedOperationLength -gt 1048576 -or [string]::IsNullOrWhiteSpace($ControlRoot) -or -not [IO.Path]::IsPathRooted($ControlRoot) -or [IO.Path]::GetFullPath($ControlRoot) -cne $ControlRoot -or -not (Test-Path -LiteralPath $ControlRoot -PathType Container)){throw 'S5157_HOST_ENTRY_ARGUMENTS'}
        Assert-CngS5157V2HostNoReparse $ControlRoot
        $opDescriptor=[ordered]@{Path=$OperationPath;Length=$ExpectedOperationLength;Sha256=$ExpectedOperationSha256}
        $null=Open-CngS5157V2HostPin $opDescriptor $pins $paths
        $operation=ConvertFrom-CngS5157V2HostJson ([IO.File]::ReadAllBytes($OperationPath)) 1048576
        Assert-CngS5157V2HostOperation $operation
        $tag='security5157-reader-v2-'+$operation.Nonce
        # Every possible output is reserved by the invocation's unique marker.
        $marker=Join-Path $ControlRoot ($tag+'.reservation')
        Write-CngS5157V2HostNewBytes $marker ([Text.Encoding]::UTF8.GetBytes($operation.Nonce))
        foreach($key in @('HostSource','GuestSource','Request','SourceManifest','HistoryManifest')){$null=Open-CngS5157V2HostPin $operation[$key] $pins $paths}
        Open-CngS5157V2HostManifests $operation $pins $paths
        $requestBytes=[IO.File]::ReadAllBytes($operation.Request.Path)
        $request=ConvertFrom-CngS5157V2HostJson $requestBytes 8192;Assert-CngS5157V2HostRequest $request $operation
        $guestBytes=[IO.File]::ReadAllBytes($operation.GuestSource.Path)
        Assert-CngS5157V2HostPins $pins
        Write-CngS5157V2HostNewJson (Join-Path $ControlRoot ($tag+'-operation-observed.json')) ([ordered]@{Operation=$operation;OperationSha256=$ExpectedOperationSha256;OperationLength=$ExpectedOperationLength})
        # No backend / credentials / VM API is constructed before all pins pass.
        if($null -eq $Backend){$Backend=New-CngS5157V2HostWindowsBackend $Credential}
        foreach($key in @('Guard','ReadMemory','FreeKiB','SetStartup','Start','Dispatch','NormalOff','EmergencyOff','CleanupJobs')){if(-not $Backend.Contains($key) -or $Backend[$key] -isnot [scriptblock]){throw 'S5157_HOST_BACKEND_SET'}}
        $guardBefore=& $Backend.Guard 'Off'
        $before=& $Backend.ReadMemory;Assert-CngS5157V2HostMemory $before
        $free=& $Backend.FreeKiB
        if(-not (Test-CngS5157V2HostInteger $free 3145728)){throw 'S5157_HOST_RAM_PREFLIGHT_REQUIRES_REVIEW'}
        Write-CngS5157V2HostNewJson (Join-Path $ControlRoot ($tag+'-memory-before.json')) $before
        $memoryTouched=$true;& $Backend.SetStartup 2147483648L|Out-Null
        $during=& $Backend.ReadMemory;Assert-CngS5157V2HostMemory $during 2147483648L
        Write-CngS5157V2HostNewJson (Join-Path $ControlRoot ($tag+'-memory-during.json')) $during
        Assert-CngS5157V2HostPins $pins
        $startAttempted=$true;& $Backend.Start|Out-Null;$null=& $Backend.Guard 'Running'
        $dispatchAttempted=$true;$dispatch=& $Backend.Dispatch $operation $guestBytes $requestBytes;$dispatchCompleted=$true
        if($dispatch -is [string]){
            $utf=New-Object Text.UTF8Encoding($false,$true);$dispatchRaw=$utf.GetBytes($dispatch)
            Write-CngS5157V2HostNewBytes (Join-Path $ControlRoot ($tag+'-raw-dispatch-returned.json')) $dispatchRaw
            $dispatch=ConvertFrom-CngS5157V2HostJson $dispatchRaw 4194304
        }
        Assert-CngS5157V2HostShape $dispatch @('Schema','Nonce','RawJson','SourceSha256','SourceUnchanged','PrimaryError','CleanupErrors','ProcessExecutionPolicy') 'DISPATCH'
        if($dispatch.Schema -isnot [string] -or $dispatch.Nonce -isnot [string] -or $dispatch.SourceSha256 -isnot [string] -or $dispatch.Schema -cne 'CNG_SECURITY5157_READER_DISPATCH_V2' -or $dispatch.Nonce -cne $operation.Nonce -or $dispatch.SourceSha256 -cne $operation.GuestSource.Sha256){throw 'S5157_HOST_DISPATCH_BINDING'}
        # Retain any returned raw string before parsing its envelope or policy.
        if($null -ne $dispatch.RawJson){
            if($dispatch.RawJson -isnot [string]){throw 'S5157_HOST_RAW_STRING_TYPE'}
            $utf=New-Object Text.UTF8Encoding($false,$true);$raw=$utf.GetBytes($dispatch.RawJson)
            $rawPath=Join-Path $ControlRoot ($tag+'-raw-returned.json')
            Write-CngS5157V2HostNewBytes $rawPath $raw;$rawSaved=$true
        }
        $policy=$dispatch.ProcessExecutionPolicy
        Write-CngS5157V2HostNewJson (Join-Path $ControlRoot ($tag+'-policy.json')) ([ordered]@{Schema=$dispatch.Schema;Nonce=$dispatch.Nonce;SourceSha256=$dispatch.SourceSha256;SourceUnchanged=$dispatch.SourceUnchanged;PrimaryError=$dispatch.PrimaryError;CleanupErrors=$dispatch.CleanupErrors;ProcessExecutionPolicy=$policy})
        if($dispatch.CleanupErrors -isnot [array]){throw 'S5157_HOST_DISPATCH_CLEANUP_TYPE'}
        foreach($errorText in $dispatch.CleanupErrors){Assert-CngS5157V2HostString $errorText 4096;$cleanup.Add('GUEST:'+ $errorText)}
        Assert-CngS5157V2HostString $dispatch.PrimaryError 4096 -AllowNull
        if($null -ne $dispatch.PrimaryError){throw ('S5157_HOST_GUEST_PRIMARY:'+ $dispatch.PrimaryError)}
        Assert-CngS5157V2HostBool $dispatch.SourceUnchanged $true 'GUEST_SOURCE_UNCHANGED';Assert-CngS5157V2HostPolicy $policy
        if(-not $rawSaved){throw 'S5157_HOST_GUEST_RAW_MISSING'}
        $validated=Read-CngS5157V2HostEnvelope $raw $operation.Nonce $operation.GuestSource.Sha256
        $destination=Join-Path $ControlRoot ($tag+'-files')
        Assert-CngS5157V2HostNoReparse $destination
        $reservation=[IO.File]::Open($destination+'.reservation',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{
            if(Test-Path -LiteralPath $destination){throw 'S5157_HOST_EXPORT_DIRECTORY_EXISTS'}
            $null=[IO.Directory]::CreateDirectory($destination);Assert-CngS5157V2HostNoReparse $destination
            foreach($name in $validated.Files.Keys){Write-CngS5157V2HostNewBytes (Join-Path $destination $name) $validated.Files[$name]}
        }finally{$reservation.Dispose()}
        $export=$validated.Summary
    }catch{$primary=[string]$_.Exception.Message}
    finally{
        if($null -ne $Backend){
            if($startAttempted){
                if($dispatchAttempted -and -not $dispatchCompleted){$emergency=$true}
                if(-not $emergency){
                    try{& $Backend.NormalOff|Out-Null;$guardAfter=& $Backend.Guard 'Off';$offConfirmed=$true}
                    catch{$cleanup.Add('NORMAL_VM_OFF:'+ $_.Exception.Message);$emergency=$true}
                }
                if($emergency){
                    try{& $Backend.EmergencyOff|Out-Null;$guardAfter=& $Backend.Guard 'Off';$offConfirmed=$true}
                    catch{$cleanup.Add('EMERGENCY_VM_OFF:'+ $_.Exception.Message)}
                }
            }
            if($memoryTouched){
                try{
                    if($startAttempted -and -not $offConfirmed){throw 'S5157_HOST_MEMORY_REQUIRES_CONFIRMED_OFF'}
                    $null=& $Backend.Guard 'Off'
                    & $Backend.SetStartup ([long]$before.Startup)|Out-Null
                    $after=& $Backend.ReadMemory;Assert-CngS5157V2HostMemory $after
                    foreach($key in @('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority')){if($before[$key] -ne $after[$key]){throw ('S5157_HOST_MEMORY_RESTORE_'+$key)}}
                    $memoryRestored=$true
                    Write-CngS5157V2HostNewJson (Join-Path $ControlRoot ($tag+'-memory-restored.json')) ([ordered]@{Restored=$true;Memory=$after})
                }catch{$cleanup.Add('MEMORY_RESTORE:'+ $_.Exception.Message)}
            }
            try{if($Backend.Contains('CleanupJobs')){& $Backend.CleanupJobs|Out-Null}}catch{$cleanup.Add('JOB_CLEANUP:'+ $_.Exception.Message)}
        }
        try{Assert-CngS5157V2HostPins $pins;$closureUnchanged=$true}catch{$cleanup.Add('SOURCE_CLOSURE:'+ $_.Exception.Message)}
        foreach($pin in $pins){try{$pin.Stream.Dispose()}catch{$cleanup.Add('PIN_CLEANUP:'+ $_.Exception.Message)}}
        if($null -ne $operation -and $null -ne $tag){
            $recorded=($null -eq $primary -and $cleanup.Count -eq 0 -and $offConfirmed -and $memoryRestored -and $closureUnchanged -and $null -ne $export -and $export.PostGuestGuardPassed -and $export.GuestSourceUnchanged -and -not $emergency)
            $complete=($recorded -and $export.GuestReaderComplete -and $export.Finalization.ReaderCompleteAfterExport -and $export.PostGuestGuardPassed -and $export.GuestSourceUnchanged)
            $availability=if($complete){'Available'}else{'Unavailable'}
            $receipt=[ordered]@{Schema='CNG_SECURITY5157_READER_HOST_FINISHED_V2';ActionId=$operation.ActionId;Nonce=$operation.Nonce;VmId=$operation.VmId;SourceRevision=$operation.SourceRevision;OperationSha256=$ExpectedOperationSha256;SourceBindings=[ordered]@{HostSource=$operation.HostSource;GuestSource=$operation.GuestSource;Request=$operation.Request;SourceManifest=$operation.SourceManifest;HistoryManifest=$operation.HistoryManifest};Window=(Get-CngS5157V2HostWindow);GuardBefore=$guardBefore;GuardAfter=$guardAfter;MemoryBefore=$before;MemoryDuring=$during;MemoryAfter=$after;ProcessExecutionPolicy=$policy;PrimaryError=$primary;CleanupErrors=$cleanup.ToArray();VmStartAttempted=$startAttempted;VmOffConfirmed=$offConfirmed;MemoryRestored=$memoryRestored;EmergencyVmOff=$emergency;SourceClosureUnchanged=$closureUnchanged;RawReturnedSaved=$rawSaved;RawReturnedEncoding='HOST_UTF8_ENCODING_OF_GUEST_EXPORT_JSON_STRING_IN_ONE_PSDIRECT_DISPATCH_JSON_STRING';Export=$export;DiagnosticEvidenceRecorded=$recorded;ReaderComplete=$complete;Availability=$availability;GuestSavedRenderedBytesTransported=($null -ne $export);IndependentGuestIdentityProved=$false;ProcessIdentityProved=$false;NoBlockProved=$false;ProductionAuthorized=$false;AutomaticRetry=$false;HostAuditChanged=$false;HostNetworkChanged=$false;HostClashChanged=$false;HardDeadline=$false;Utc=[DateTime]::UtcNow.ToString('o')}
            Write-CngS5157V2HostNewJson (Join-Path $ControlRoot ($tag+'-finished.json')) $receipt
        }
    }
    if($null -eq $receipt){throw ('S5157_HOST_ADMISSION_FAILED:'+ $primary)}
    return $receipt
}
