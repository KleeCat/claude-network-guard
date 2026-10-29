# A.7.50O322: canonical aggregate digest for existing WFP policy-object snapshots.
# PREPARED, NOT RUN. Reads only pinned Guest-local XML and emits hashes/counts, never raw values.
# No new WFP capture, WFP writes, option changes, network probes or VM mutations.
# Raw XML and all raw values remain inside the Guest. Only counts and aggregate hashes leave.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$base='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBase='ab477f2d-9128-49e1-925b-4986a78e5d5b'

function Assert-A750O322HostGuard {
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
        throw 'A750O322_ABORT_HOST_VM_ISOLATION'
    }
}

Assert-A750O322HostGuard
Write-Host 'A750O322_HOST_PREFLIGHT_PASSED=True'
$credential=Get-Credential -Message 'Disposable offline Guest local administrator (read-only existing WFP snapshot analysis)'
$session=$null
try{
    $session=New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $result=Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'

        function Get-A750O322Hash([string]$value){
            $alg=[Security.Cryptography.SHA256]::Create()
            try{
                [BitConverter]::ToString($alg.ComputeHash([Text.Encoding]::UTF8.GetBytes($value))).Replace('-','')
            }finally{$alg.Dispose()}
        }

        function Add-A750O322Token($contexts,[string]$token){
            foreach($context in $contexts){[void]$context.Builder.AppendLine($token)}
        }

        function Get-A750O322Snapshot([string]$file){
            if(-not (Test-Path -LiteralPath $file -PathType Leaf)){
                throw 'A750O322_ABORT_SNAPSHOT_MISSING'
            }
            $rawHash=(Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
            $length=(Get-Item -LiteralPath $file -ErrorAction Stop).Length
            $expected=if($file -like '*wfpstate-01.xml'){'291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579'}else{'34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48'}
            if($rawHash -cne $expected -or [long]$length -ne 1782883){
                throw 'A750O322_ABORT_SNAPSHOT_HASH_OR_LENGTH'
            }

            $sections=@('filters','providers','providercontexts','layers','callouts','sublayers')
            $items=@{}
            foreach($section in $sections){$items[$section]=New-Object 'System.Collections.Generic.List[string]'}
            $stack=New-Object 'System.Collections.Generic.List[object]'
            $settings=New-Object System.Xml.XmlReaderSettings
            $settings.ConformanceLevel=[System.Xml.ConformanceLevel]::Fragment
            $settings.DtdProcessing=[System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver=$null
            $settings.IgnoreComments=$true
            $settings.IgnoreWhitespace=$true
            $reader=$null
            try{
                $reader=[System.Xml.XmlReader]::Create($file,$settings)
                while($reader.Read()){
                    if($reader.NodeType -eq [System.Xml.XmlNodeType]::Element){
                        $name=$reader.LocalName.ToLowerInvariant()
                        $parentPath=''
                        $parentName=''
                        $active=New-Object 'System.Collections.Generic.List[object]'
                        if($stack.Count -gt 0){
                            $parentFrame=$stack[$stack.Count-1]
                            $parentPath=[string]$parentFrame.Path
                            $parentName=[string]$parentFrame.Name
                            foreach($context in $parentFrame.ActiveContexts){$active.Add($context)}
                        }
                        $elementPath=if([string]::IsNullOrEmpty($parentPath)){$name}else{$parentPath+'/'+$name}
                        $sectionName=''
                        if($name -eq 'item'){
                            foreach($section in $sections){
                                if($parentName -ceq $section){
                                    $sectionName=$section
                                    break
                                }
                            }
                        }
                        $newContext=$null
                        if(-not [string]::IsNullOrEmpty($sectionName)){
                            $newContext=@{Section=$sectionName;Builder=(New-Object System.Text.StringBuilder)}
                            $active.Add($newContext)
                        }

                        $attrs=@()
                        if($reader.HasAttributes){
                            for($i=0;$i -lt $reader.AttributeCount;$i++){
                                [void]$reader.MoveToAttribute($i)
                                $attrs+=($reader.LocalName.ToLowerInvariant()+'='+ (Get-A750O322Hash ([string]$reader.Value)))
                            }
                            [void]$reader.MoveToElement()
                        }
                        $attrToken=@($attrs | Sort-Object) -join ';'
                        Add-A750O322Token $active ('E|{0}|{1}|{2}' -f $reader.Depth,$name,$attrToken)

                        if($reader.IsEmptyElement){
                            Add-A750O322Token $active ('X|{0}|{1}' -f $reader.Depth,$name)
                            if($null -ne $newContext){
                                $itemHash=Get-A750O322Hash ($newContext.Builder.ToString())
                                $items[$newContext.Section].Add($itemHash)
                            }
                        }else{
                            $stack.Add(@{Name=$name;Path=$elementPath;ActiveContexts=$active;OwnContext=$newContext;Depth=$reader.Depth})
                        }
                    }elseif($reader.NodeType -eq [System.Xml.XmlNodeType]::Text -or
                             $reader.NodeType -eq [System.Xml.XmlNodeType]::CDATA -or
                             $reader.NodeType -eq [System.Xml.XmlNodeType]::SignificantWhitespace){
                        if($stack.Count -gt 0){
                            $active=$stack[$stack.Count-1].ActiveContexts
                            Add-A750O322Token $active ('T|{0}|{1}' -f $reader.Depth,(Get-A750O322Hash ([string]$reader.Value)))
                        }
                    }elseif($reader.NodeType -eq [System.Xml.XmlNodeType]::EndElement){
                        if($stack.Count -le 0){throw 'A750O322_ABORT_XML_STACK'}
                        $frame=$stack[$stack.Count-1]
                        Add-A750O322Token $frame.ActiveContexts ('X|{0}|{1}' -f $reader.Depth,$frame.Name)
                        if($null -ne $frame.OwnContext){
                            $itemHash=Get-A750O322Hash ($frame.OwnContext.Builder.ToString())
                            $items[$frame.OwnContext.Section].Add($itemHash)
                        }
                        $stack.RemoveAt($stack.Count-1)
                    }
                }
            }catch{
                throw 'A750O322_ABORT_CANONICAL_ITEM_HASH'
            }finally{
                if($null -ne $reader){$reader.Close()}
            }
            [pscustomobject]@{RawSHA256=$rawHash;Bytes=[long]$length;Items=$items}
        }

        function Compare-A750O322Multisets($left,$right){
            $a=@($left | Sort-Object)
            $b=@($right | Sort-Object)
            $i=0;$j=0;$same=0
            while($i -lt $a.Count -and $j -lt $b.Count){
                $cmp=[string]::CompareOrdinal([string]$a[$i],[string]$b[$j])
                if($cmp -eq 0){$same++;$i++;$j++}
                elseif($cmp -lt 0){$i++}
                else{$j++}
            }
            [int]($a.Count+$b.Count-(2*$same))
        }

        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $stage=Join-Path $env:LOCALAPPDATA 'CNG-A750O2-WfpStateStability-20261029'
        $oldStage=Join-Path $env:LOCALAPPDATA 'CNG-A750O-WfpStateStability'
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
           $cs.Manufacturer -cne 'Microsoft Corporation' -or
           $cs.Model -cne 'Virtual Machine' -or
           [string]$os.BuildNumber -ne '26300' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           -not (Test-Path -LiteralPath $stage -PathType Container) -or
           -not (Test-Path -LiteralPath $oldStage -PathType Container)){
            throw 'A750O322_ABORT_GUEST_IDENTITY_OR_EVIDENCE_DIR'
        }

        $one=Get-A750O322Snapshot (Join-Path $stage 'wfpstate-01.xml')
        $two=Get-A750O322Snapshot (Join-Path $stage 'wfpstate-02.xml')
        $expectedCounts=@{filters=498;providers=13;providercontexts=335;layers=99;callouts=90;sublayers=22}
        $sectionResults=@()
        foreach($section in @('filters','providers','providercontexts','layers','callouts','sublayers')){
            $left=@($one.Items[$section])
            $right=@($two.Items[$section])
            $changed=Compare-A750O322Multisets $left $right
            $sectionResults+= [pscustomobject]@{
                Section=$section
                SnapshotOneItems=$left.Count
                SnapshotTwoItems=$right.Count
                ChangedItemHashOccurrences=$changed
                ItemContentMultisetsEqual=($changed -eq 0)
            }
        }
        $netsh=Join-Path $env:WINDIR 'System32\netsh.exe'
        $optionLines=@(& $netsh wfp show options optionsfor=netevents 2>&1)
        if($LASTEXITCODE -ne 0){throw 'A750O322_ABORT_NETEVENTS_OPTION_READ'}
        $optionHash=Get-A750O322Hash ([string]::Join([Environment]::NewLine,[string[]]$optionLines))
        $canonicalRowsOne=@()
        $canonicalRowsTwo=@()
        $sectionDigests=@()
        foreach($section in @('filters','providers','providercontexts','layers','callouts','sublayers')){
            $sortedOne=@($one.Items[$section] | Sort-Object -CaseSensitive)
            $sortedTwo=@($two.Items[$section] | Sort-Object -CaseSensitive)
            $sectionDigestOne=Get-A750O322Hash ([string]::Join("`n",[string[]]$sortedOne))
            $sectionDigestTwo=Get-A750O322Hash ([string]::Join("`n",[string[]]$sortedTwo))
            $canonicalRowsOne+=('{0}|{1}|{2}' -f $section,$sortedOne.Count,$sectionDigestOne)
            $canonicalRowsTwo+=('{0}|{1}|{2}' -f $section,$sortedTwo.Count,$sectionDigestTwo)
            $sectionDigests+= [pscustomobject]@{
                Section=$section
                SnapshotOneItems=$sortedOne.Count
                SnapshotTwoItems=$sortedTwo.Count
                SnapshotOneCanonicalSectionSHA256=$sectionDigestOne
                SnapshotTwoCanonicalSectionSHA256=$sectionDigestTwo
                SectionDigestsEqual=($sectionDigestOne -ceq $sectionDigestTwo)
            }
        }
        $canonicalRowsOne+=('netevents|{0}' -f $optionHash)
        $canonicalRowsTwo+=('netevents|{0}' -f $optionHash)
        $stateDigestOne=Get-A750O322Hash ([string]::Join("`n",[string[]]$canonicalRowsOne))
        $stateDigestTwo=Get-A750O322Hash ([string]::Join("`n",[string[]]$canonicalRowsTwo))
        [pscustomobject]@{
            GuestBuild=$os.BuildNumber
            GuestPhysicalNICs=@(Get-NetAdapter -Physical -ErrorAction Stop).Count
            SnapshotOneSHA256=$one.RawSHA256
            SnapshotTwoSHA256=$two.RawSHA256
            SnapshotBytesEqual=($one.Bytes -eq $two.Bytes)
            PolicyCollectionResults=$sectionResults
            ExpectedCollectionCountsMatchA750O3=(@($sectionResults | Where-Object {$_.SnapshotOneItems -ne $expectedCounts[$_.Section] -or $_.SnapshotTwoItems -ne $expectedCounts[$_.Section]}).Count -eq 0)
            AllPolicyCollectionItemMultisetsEqual=(@($sectionResults | Where-Object {-not $_.ItemContentMultisetsEqual}).Count -eq 0)
            NetEventsOptionFingerprintNow=$optionHash
            NetEventsOptionMatchesA750O2=($optionHash -ceq '4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25')
            CanonicalSectionDigests=$sectionDigests
            CanonicalPolicyObjectStateDigestSnapshotOne=$stateDigestOne
            CanonicalPolicyObjectStateDigestSnapshotTwo=$stateDigestTwo
            CanonicalPolicyObjectStateDigestsEqual=($stateDigestOne -ceq $stateDigestTwo)
            OriginalA750OFailureDirectoryExists=(Test-Path -LiteralPath $oldStage -PathType Container)
            RawXmlAndItemValuesExported=$false
            WfpPolicyWritesByThisScript=0
            WfpOptionWritesByThisScript=0
            NetworkProbesByThisScript=0
        }
    }
    $candidate=@($result | Where-Object {$null -ne $_ -and $null -ne $_.PSObject.Properties['PolicyCollectionResults']})
    if($candidate.Count -ne 1){throw 'A750O322_ABORT_GUEST_RESULT_SHAPE'}
    $r=$candidate[0]
    Write-Host 'A750O322_POLICY_OBJECT_DIFF_BEGIN'
    $r | ConvertTo-Json -Depth 7
    Write-Host 'A750O322_POLICY_OBJECT_DIFF_END'
    if($r.GuestPhysicalNICs -ne 0 -or
       -not $r.ExpectedCollectionCountsMatchA750O3 -or
       -not $r.AllPolicyCollectionItemMultisetsEqual -or
       -not $r.NetEventsOptionMatchesA750O2 -or
       -not $r.CanonicalPolicyObjectStateDigestsEqual -or
       -not $r.OriginalA750OFailureDirectoryExists -or
       $r.RawXmlAndItemValuesExported -or
       $r.WfpPolicyWritesByThisScript -ne 0 -or
       $r.WfpOptionWritesByThisScript -ne 0 -or
       $r.NetworkProbesByThisScript -ne 0){
        throw 'A750O322_ABORT_FINAL_READONLY_GUEST_CHECK'
    }
    Write-Host ('A750O322_EXPECTED_COLLECTION_COUNTS_MATCH='+[string]$r.ExpectedCollectionCountsMatchA750O3)
    Write-Host ('A750O322_POLICY_OBJECT_MULTISETS_EQUAL='+[string]$r.AllPolicyCollectionItemMultisetsEqual)
    Write-Host ('A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL='+[string]$r.CanonicalPolicyObjectStateDigestsEqual)
    Write-Host ('A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL='+[string]$r.CanonicalPolicyObjectStateDigestsEqual)
    Write-Host ('A750O322_CANONICAL_POLICY_STATE_DIGEST_SNAPSHOT_ONE='+[string]$r.CanonicalPolicyObjectStateDigestSnapshotOne)
    Write-Host ('A750O322_CANONICAL_POLICY_STATE_DIGEST_SNAPSHOT_TWO='+[string]$r.CanonicalPolicyObjectStateDigestSnapshotTwo)
    Write-Host 'A750O322_NO_WFP_POLICY_OR_OPTION_WRITES=True'
    Write-Host 'A750O322_NO_NETWORK_PROBES=True'
    Write-Host 'A750O322_RAW_XML_AND_VALUES_REMAIN_GUEST_ONLY=True'
    Write-Host 'A750O322_ANALYSIS_COMPLETED=True'
    Write-Host 'A750O322_PRODUCTION_NO_GO=True'
}
finally{
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
    Assert-A750O322HostGuard
    Write-Host 'A750O322_HOST_GUEST_ISOLATION_UNCHANGED=True'
    Write-Host 'A750O322_FINAL_HOST_GUARD_PASSED=True'
}
