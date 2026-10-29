# A.7.50O31: path-aware analysis of the two already-captured A750O2 snapshots.
# PREPARED, NOT RUN. No new WFP state capture; no WFP policy/option writes;
# no network probes, no VM config changes. Raw XML and raw values stay in Guest.
# Output contains only SHA256s, counts, XML tag-name paths and change counts; no raw values.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$base='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBase='ab477f2d-9128-49e1-925b-4986a78e5d5b'

function Assert-A750O31HostGuard {
    $v=Get-VM -Id $vmId -ErrorAction Stop
    $h=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dv=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $cp=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $old=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oc=@(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $sw=@(Get-VMNetworkAdapter -VM $old -ErrorAction Stop |
        Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
       [string]$v.State -ne 'Running' -or
       @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop).Count -ne 0 -or
       $h.Count -ne 1 -or
       -not [string]::Equals([string]$h[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or
       -not (Test-Path -LiteralPath $disk -PathType Leaf) -or
       $dv.Count -ne 1 -or
       -not [string]::IsNullOrWhiteSpace([string]$dv[0].Path) -or
       $cp.Count -ne 1 -or [string]$cp[0].Id -ne $base -or
       $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
       [string]$old.State -ne 'Off' -or
       $oc.Count -ne 1 -or [string]$oc[0].Id -ne $originalBase -or
       $sw.Count -ne 0){
        throw 'A750O31_ABORT_HOST_VM_ISOLATION'
    }
}

Assert-A750O31HostGuard
Write-Host 'A750O31_HOST_PREFLIGHT_PASSED=True'
$credential=Get-Credential -Message 'Disposable offline Guest local administrator (read-only existing snapshot analysis)'
$session=$null
try {
    $session=New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $result=Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
function Get-A750O31StringHash([string]$value) {
    $alg=[Security.Cryptography.SHA256]::Create()
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($value)
        return [BitConverter]::ToString($alg.ComputeHash($bytes)).Replace('-','')
    } finally {
        $alg.Dispose()
    }
}

function Add-A750O31HashValue($map,[string]$key,[string]$valueHash) {
    if(-not $map.ContainsKey($key)){
        $map[$key]=New-Object 'System.Collections.Generic.List[string]'
    }
    $map[$key].Add($valueHash)
}

function Get-A750O31SnapshotSummary([string]$file) {
    if(-not (Test-Path -LiteralPath $file -PathType Leaf)){
        throw 'A750O31_ABORT_EXISTING_SNAPSHOT_MISSING'
    }
    $item=Get-Item -LiteralPath $file -ErrorAction Stop
    $rawHash=(Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
    $elementCounts=@{}
    $leafHashes=@{}
    $attributeHashes=@{}
    $sectionCounts=@{
        layers=0
        filters=0
        providers=0
        sublayers=0
        callouts=0
        providercontexts=0
    }
    $structure=New-Object System.Text.StringBuilder
    $stack=New-Object 'System.Collections.Generic.List[object]'
    $settings=New-Object System.Xml.XmlReaderSettings
    $settings.ConformanceLevel=[System.Xml.ConformanceLevel]::Fragment
    $settings.DtdProcessing=[System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.IgnoreComments=$true
    $settings.IgnoreWhitespace=$true
    $reader=$null
    try {
        $reader=[System.Xml.XmlReader]::Create($file,$settings)
        while($reader.Read()){
            if($reader.NodeType -eq [System.Xml.XmlNodeType]::Element){
                $name=$reader.LocalName.ToLowerInvariant()
                $parentName=''
                if($stack.Count -gt 0){
                    $parent=$stack[$stack.Count-1]
                    $parent.HasChild=$true
                    $parentName=[string]$parent.Name
                }
                $ancestorNames=@($stack | ForEach-Object {[string]$_.Name})
                $elementPath=(@($ancestorNames)+$name) -join '/'
                if($elementCounts.ContainsKey($name)){$elementCounts[$name]++}
                else{$elementCounts[$name]=1}

                if($name -eq 'item' -and $sectionCounts.ContainsKey($parentName)){
                    $sectionCounts[$parentName]++
                }

                $attrNames=@()
                if($reader.HasAttributes){
                    for($i=0;$i -lt $reader.AttributeCount;$i++){
                        [void]$reader.MoveToAttribute($i)
                        $attrName=$reader.LocalName.ToLowerInvariant()
                        $attrNames+= $attrName
                        $attrKey=$elementPath+'@'+$attrName
                        Add-A750O31HashValue $attributeHashes $attrKey (Get-A750O31StringHash ([string]$reader.Value))
                    }
                    [void]$reader.MoveToElement()
                }
                $attrToken=(@($attrNames | Sort-Object -Unique) -join ',')
                [void]$structure.AppendLine(('E|{0}|{1}|{2}' -f $reader.Depth,$name,$attrToken))

                if($reader.IsEmptyElement){
                    [void]$structure.AppendLine(('X|{0}|{1}' -f $reader.Depth,$name))
                } else {
                    $entry=@{
                        Name=$name
                        HasChild=$false
                        Text=(New-Object System.Text.StringBuilder)
                    }
                    $stack.Add($entry)
                }
            } elseif($reader.NodeType -eq [System.Xml.XmlNodeType]::Text -or
                     $reader.NodeType -eq [System.Xml.XmlNodeType]::CDATA -or
                     $reader.NodeType -eq [System.Xml.XmlNodeType]::SignificantWhitespace){
                if($stack.Count -gt 0){
                    [void]$stack[$stack.Count-1].Text.Append($reader.Value)
                }
            } elseif($reader.NodeType -eq [System.Xml.XmlNodeType]::EndElement){
                if($stack.Count -le 0){throw 'A750O31_ABORT_XML_STACK'}
                $entry=$stack[$stack.Count-1]
                $value=$entry.Text.ToString().Trim()
                if(-not $entry.HasChild -and $value.Length -gt 0){
                    $leafPath=(@($stack | ForEach-Object {[string]$_.Name}) -join '/')
                    Add-A750O31HashValue $leafHashes $leafPath (Get-A750O31StringHash $value)
                }
                [void]$structure.AppendLine(('X|{0}|{1}' -f $reader.Depth,$entry.Name))
                $stack.RemoveAt($stack.Count-1)
            }
        }
    } catch {
        # Never emit parser exceptions; they can include local Guest paths.
        throw 'A750O31_ABORT_XML_FRAGMENT_SCAN'
    } finally {
        if($null -ne $reader){$reader.Close()}
    }

    [pscustomobject]@{
        FileName=[IO.Path]::GetFileName($file)
        RawSHA256=$rawHash
        Bytes=[long]$item.Length
        ElementCountTotal=($elementCounts.Values | Measure-Object -Sum).Sum
        ElementCounts=$elementCounts
        SectionItemCounts=$sectionCounts
        LeafValueHashes=$leafHashes
        AttributeValueHashes=$attributeHashes
        StructureSHA256=(Get-A750O31StringHash $structure.ToString())
    }
}

function Compare-A750O31HashMaps($leftMap,$rightMap,[string]$kind) {
    $keys=@(@($leftMap.Keys)+@($rightMap.Keys) | Sort-Object -Unique)
    $changes=New-Object 'System.Collections.Generic.List[object]'
    foreach($key in $keys){
        $leftValues=@()
        $rightValues=@()
        if($leftMap.ContainsKey($key)){$leftValues=@($leftMap[$key] | Sort-Object)}
        if($rightMap.ContainsKey($key)){$rightValues=@($rightMap[$key] | Sort-Object)}
        $i=0;$j=0;$intersection=0
        while($i -lt $leftValues.Count -and $j -lt $rightValues.Count){
            $cmp=[string]::CompareOrdinal([string]$leftValues[$i],[string]$rightValues[$j])
            if($cmp -eq 0){$intersection++;$i++;$j++}
            elseif($cmp -lt 0){$i++}
            else{$j++}
        }
        $changed=$leftValues.Count+$rightValues.Count-(2*$intersection)
        if($changed -gt 0){
            $changes.Add([pscustomobject]@{
                Name=[string]$key
                SnapshotOneValueCount=$leftValues.Count
                SnapshotTwoValueCount=$rightValues.Count
                ChangedValueOccurrences=$changed
            })
        }
    }
    @($changes | Sort-Object -Property @{Expression='ChangedValueOccurrences';Descending=$true},Name | Select-Object -First 20)
}

function Compare-A750O31ElementCounts($leftMap,$rightMap) {
    $keys=@(@($leftMap.Keys)+@($rightMap.Keys) | Sort-Object -Unique)
    $changes=New-Object 'System.Collections.Generic.List[object]'
    foreach($key in $keys){
        $a=0;$b=0
        if($leftMap.ContainsKey($key)){$a=[int]$leftMap[$key]}
        if($rightMap.ContainsKey($key)){$b=[int]$rightMap[$key]}
        if($a -ne $b){
            $changes.Add([pscustomobject]@{Name=[string]$key;SnapshotOneCount=$a;SnapshotTwoCount=$b})
        }
    }
    @($changes | Sort-Object -Property @{Expression={ [math]::Abs($_.SnapshotOneCount-$_.SnapshotTwoCount) };Descending=$true},Name | Select-Object -First 20)
}

        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $stage=Join-Path $env:LOCALAPPDATA 'CNG-A750O2-WfpStateStability-20261029'
        $oldStage=Join-Path $env:LOCALAPPDATA 'CNG-A750O-WfpStateStability'
        $fileOne=Join-Path $stage 'wfpstate-01.xml'
        $fileTwo=Join-Path $stage 'wfpstate-02.xml'
        $expectedOne='291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579'
        $expectedTwo='34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48'
        $expectedBytes=[long]1782883
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
           $cs.Manufacturer -cne 'Microsoft Corporation' -or
           $cs.Model -cne 'Virtual Machine' -or
           [string]$os.BuildNumber -ne '26300' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           -not (Test-Path -LiteralPath $stage -PathType Container) -or
           -not (Test-Path -LiteralPath $oldStage -PathType Container) -or
           -not (Test-Path -LiteralPath $fileOne -PathType Leaf) -or
           -not (Test-Path -LiteralPath $fileTwo -PathType Leaf)){
            throw 'A750O31_ABORT_GUEST_IDENTITY_OR_SNAPSHOT_MISSING'
        }
        $one=Get-A750O31SnapshotSummary $fileOne
        $two=Get-A750O31SnapshotSummary $fileTwo
        if($one.RawSHA256 -cne $expectedOne -or
           $two.RawSHA256 -cne $expectedTwo -or
           $one.Bytes -ne $expectedBytes -or $two.Bytes -ne $expectedBytes){
            throw 'A750O31_ABORT_SNAPSHOT_HASH_OR_LENGTH_MISMATCH'
        }
        $leafChanges=@(Compare-A750O31HashMaps $one.LeafValueHashes $two.LeafValueHashes 'leaf')
        $attributeChanges=@(Compare-A750O31HashMaps $one.AttributeValueHashes $two.AttributeValueHashes 'attribute')
        $elementCountChanges=@(Compare-A750O31ElementCounts $one.ElementCounts $two.ElementCounts)
        $netsh=Join-Path $env:WINDIR 'System32\netsh.exe'
        $optLines=@(& $netsh wfp show options optionsfor=netevents 2>&1)
        $optExit=$LASTEXITCODE
        if($optExit -ne 0){throw 'A750O31_ABORT_NETEVENTS_OPTION_READ'}
        $optText=[string]::Join([Environment]::NewLine,[string[]]$optLines)
        $optHash=Get-A750O31StringHash $optText
        [pscustomobject]@{
            GuestBuild=$os.BuildNumber
            GuestPhysicalNICs=@(Get-NetAdapter -Physical -ErrorAction Stop).Count
            SnapshotOne=[pscustomobject]@{
                RawSHA256=$one.RawSHA256;Bytes=$one.Bytes;ElementCountTotal=$one.ElementCountTotal
                StructureSHA256=$one.StructureSHA256;SectionItemCounts=$one.SectionItemCounts
            }
            SnapshotTwo=[pscustomobject]@{
                RawSHA256=$two.RawSHA256;Bytes=$two.Bytes;ElementCountTotal=$two.ElementCountTotal
                StructureSHA256=$two.StructureSHA256;SectionItemCounts=$two.SectionItemCounts
            }
            RawStateHashesEqual=($one.RawSHA256 -ceq $two.RawSHA256)
            StructureHashesEqual=($one.StructureSHA256 -ceq $two.StructureSHA256)
            ElementCountsEqual=($elementCountChanges.Count -eq 0)
            ElementCountChanges=$elementCountChanges
            LeafValuePathChangeCount=$leafChanges.Count
            LeafValuePathChanges=$leafChanges
            AttributeValuePathChangeCount=$attributeChanges.Count
            AttributeValuePathChanges=$attributeChanges
            NetEventsOptionFingerprintNow=$optHash
            NetEventsOptionMatchesA750O2=($optHash -ceq '4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25')
            RawXmlKeptInsideGuest=$true
            OriginalA750OFailureDirectoryExists=(Test-Path -LiteralPath $oldStage -PathType Container)
            RawLeafAndAttributeValuesExported=$false
            WfpPolicyWritesByThisScript=0
            WfpOptionWritesByThisScript=0
            NetworkProbesByThisScript=0
        }
    }
    $candidates=@($result | Where-Object {
        $null -ne $_ -and
        $null -ne $_.PSObject.Properties['SnapshotOne'] -and
        $null -ne $_.PSObject.Properties['SnapshotTwo'] -and
        $null -ne $_.PSObject.Properties['LeafValuePathChanges']
    })
    if($candidates.Count -ne 1){throw 'A750O31_ABORT_GUEST_RESULT_SHAPE'}
    $r=$candidates[0]
    Write-Host 'A750O31_SANITIZED_SNAPSHOT_DIFF_BEGIN'
    $r | ConvertTo-Json -Depth 8
    Write-Host 'A750O31_SANITIZED_SNAPSHOT_DIFF_END'
    Write-Host 'A750O31_NO_WFP_POLICY_OR_OPTION_WRITES=True'
    Write-Host 'A750O31_NO_NETWORK_PROBES=True'
    Write-Host 'A750O31_RAW_XML_AND_RAW_VALUES_REMAIN_GUEST_ONLY=True'
    Write-Host ('A750O31_STRUCTURE_HASHES_EQUAL='+[string]$r.StructureHashesEqual)
    Write-Host ('A750O31_ELEMENT_COUNTS_EQUAL='+[string]$r.ElementCountsEqual)
    Write-Host ('A750O31_NETEVENTS_OPTION_MATCHES_A750O2='+[string]$r.NetEventsOptionMatchesA750O2)
    if($r.GuestPhysicalNICs -ne 0 -or
       $r.WfpPolicyWritesByThisScript -ne 0 -or
       $r.WfpOptionWritesByThisScript -ne 0 -or
       $r.NetworkProbesByThisScript -ne 0 -or
       -not $r.OriginalA750OFailureDirectoryExists -or
       $r.RawLeafAndAttributeValuesExported){
        throw 'A750O31_ABORT_FINAL_READONLY_GUEST_CHECK'
    }
    Write-Host 'A750O31_EXISTING_SNAPSHOT_DIFF_ANALYSIS_COMPLETED=True'
    Write-Host 'A750O31_PRODUCTION_NO_GO=True'
}
finally {
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
    Assert-A750O31HostGuard
    Write-Host 'A750O31_HOST_GUEST_ISOLATION_UNCHANGED=True'
    Write-Host 'A750O31_FINAL_HOST_GUARD_PASSED=True'
}
