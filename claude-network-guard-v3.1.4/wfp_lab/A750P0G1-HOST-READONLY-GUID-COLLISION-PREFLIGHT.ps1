# A.7.32 P0G1: read-only baseline GUID collision preflight.
# PREPARED, NOT RUN. Reads existing Guest-local snapshots and synthetic EXE hashes only.
# No WFP engine calls, WFP writes/options, network probes, Guest file writes, or VM mutations.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$base='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBase='ab477f2d-9128-49e1-925b-4986a78e5d5b'
$expectedOne='291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579'
$expectedTwo='34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48'
$proposed=@(
    [pscustomobject]@{Name='Provider';Guid='A7503220-7A32-4D00-8000-000000000001'},
    [pscustomobject]@{Name='Sublayer';Guid='A7503220-7A32-4D00-8000-000000000002'},
    [pscustomobject]@{Name='FilterV4Address';Guid='A7503220-7A32-4D00-8000-000000000011'},
    [pscustomobject]@{Name='FilterV4Port';Guid='A7503220-7A32-4D00-8000-000000000012'},
    [pscustomobject]@{Name='FilterV4Protocol';Guid='A7503220-7A32-4D00-8000-000000000013'},
    [pscustomobject]@{Name='FilterV6';Guid='A7503220-7A32-4D00-8000-000000000014'}
)

function Assert-A750P0G1ResultRows {
    param([object[]]$Rows,[object[]]$Expected,[switch]$RequireAbsent)
    if(@($Rows).Count -ne 6 -or @($Expected).Count -ne 6){
        throw 'A750P0G1_ABORT_RESULT_ROW_COUNT'
    }
    $seenNames=@{}
    $seenGuids=@{}
    foreach($row in $Rows){
        if($null -eq $row -or
           $null -eq $row.PSObject.Properties['ObjectName'] -or
           $null -eq $row.PSObject.Properties['ProposedGuid'] -or
           $null -eq $row.PSObject.Properties['SnapshotOneOccurrences'] -or
           $null -eq $row.PSObject.Properties['SnapshotTwoOccurrences'] -or
           $null -eq $row.PSObject.Properties['AbsentFromBothSnapshots']){
            throw 'A750P0G1_ABORT_RESULT_ROW_SHAPE'
        }
        if($row.ObjectName -isnot [string] -or $row.ProposedGuid -isnot [string]){
            throw 'A750P0G1_ABORT_RESULT_ROW_ID_TYPE'
        }
        $match=@($Expected | Where-Object {$_.Name -ceq $row.ObjectName})
        if($match.Count -ne 1 -or $row.ProposedGuid -cne $match[0].Guid -or
           $seenNames.ContainsKey($row.ObjectName) -or $seenGuids.ContainsKey($row.ProposedGuid)){
            throw 'A750P0G1_ABORT_RESULT_ROW_IDENTITY'
        }
        $seenNames[$row.ObjectName]=$true
        $seenGuids[$row.ProposedGuid]=$true
        foreach($count in @($row.SnapshotOneOccurrences,$row.SnapshotTwoOccurrences)){
            if(($count -isnot [int] -and $count -isnot [long]) -or $count -lt 0){
                throw 'A750P0G1_ABORT_RESULT_OCCURRENCE_COUNT'
            }
        }
        $absent=($row.SnapshotOneOccurrences -eq 0 -and $row.SnapshotTwoOccurrences -eq 0)
        if($row.AbsentFromBothSnapshots -isnot [bool] -or $row.AbsentFromBothSnapshots -ne $absent){
            throw 'A750P0G1_ABORT_RESULT_ABSENCE_FLAG'
        }
        if($RequireAbsent -and -not $absent){throw 'A750P0G1_ABORT_GUID_COLLISION'}
    }
}

function Assert-A750P0G1HostGuard {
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
        throw 'A750P0G1_ABORT_HOST_VM_ISOLATION'
    }
}

Assert-A750P0G1HostGuard
Write-Host 'A750P0G1_HOST_PREFLIGHT_PASSED=True'
$session=$null
try{
    $credential=Get-Credential -Message 'Disposable offline Guest local administrator (read-only GUID collision preflight)'
    if($null -eq $credential){throw 'A750P0G1_ABORT_CREDENTIAL_CANCELLED'}
    $session=New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $proposedJson=ConvertTo-Json -InputObject @($proposed) -Compress -Depth 3
    $result=Invoke-Command -Session $session -ArgumentList $proposedJson,$expectedOne,$expectedTwo -ErrorAction Stop -ScriptBlock {
        param([string]$ProposedJson,[string]$HashOne,[string]$HashTwo)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        function Get-A750P0G1ExpectedGuidEntries {
            @(
                [pscustomobject]@{Name='Provider';Guid='A7503220-7A32-4D00-8000-000000000001'},
                [pscustomobject]@{Name='Sublayer';Guid='A7503220-7A32-4D00-8000-000000000002'},
                [pscustomobject]@{Name='FilterV4Address';Guid='A7503220-7A32-4D00-8000-000000000011'},
                [pscustomobject]@{Name='FilterV4Port';Guid='A7503220-7A32-4D00-8000-000000000012'},
                [pscustomobject]@{Name='FilterV4Protocol';Guid='A7503220-7A32-4D00-8000-000000000013'},
                [pscustomobject]@{Name='FilterV6';Guid='A7503220-7A32-4D00-8000-000000000014'}
            )
        }

        function Assert-A750P0G1GuidEntries {
            param([object[]]$Entries)
            if(@($Entries).Count -ne 6){throw 'A750P0G1_ABORT_PROPOSED_GUID_COUNT'}
            $expected=@(Get-A750P0G1ExpectedGuidEntries)
            $seenNames=@{}
            $seenGuids=@{}
            foreach($item in $Entries){
                if($null -eq $item -or
                   $null -eq $item.PSObject.Properties['Name'] -or
                   $null -eq $item.PSObject.Properties['Guid'] -or
                   @($item.PSObject.Properties).Count -ne 2){
                    throw 'A750P0G1_ABORT_PROPOSED_GUID_SHAPE'
                }
                if($item.Name -isnot [string] -or $item.Guid -isnot [string]){
                    throw 'A750P0G1_ABORT_PROPOSED_GUID_SCALAR'
                }
                $parsedGuid=[guid]::Empty
                $match=@($expected | Where-Object {$_.Name -ceq $item.Name})
                if(-not [guid]::TryParseExact($item.Guid,'D',[ref]$parsedGuid) -or
                   $match.Count -ne 1 -or $item.Guid -cne $match[0].Guid -or
                   $seenNames.ContainsKey($item.Name) -or $seenGuids.ContainsKey($item.Guid)){
                    throw 'A750P0G1_ABORT_PROPOSED_GUID_IDENTITY'
                }
                $seenNames[$item.Name]=$true
                $seenGuids[$item.Guid]=$true
            }
        }

        function ConvertFrom-A750P0G1GuidJson {
            param([string]$Json)
            # Windows PowerShell 5.1 emits a JSON array as one pipeline object.
            # Assign first, then enumerate the array expression; do not use @(json | ConvertFrom-Json).
            $parsed=ConvertFrom-Json -InputObject $Json -ErrorAction Stop
            $entries=@($parsed)
            Assert-A750P0G1GuidEntries -Entries $entries
            return $entries
        }

        function ConvertFrom-A750P0G1SnapshotBytes {
            param([byte[]]$Bytes,[string]$ExpectedHash,[long]$ExpectedLength)
            if($null -eq $Bytes -or $Bytes.LongLength -ne $ExpectedLength){
                throw 'A750P0G1_ABORT_SNAPSHOT_BUFFER_LENGTH'
            }
            $algorithm=[Security.Cryptography.SHA256]::Create()
            try{$bufferHash=([BitConverter]::ToString($algorithm.ComputeHash($Bytes))).Replace('-','')}
            finally{$algorithm.Dispose()}
            if($bufferHash -cne $ExpectedHash){throw 'A750P0G1_ABORT_SNAPSHOT_BUFFER_HASH'}
            # Decode exactly the verified bytes, preserving ReadAllText BOM detection.
            $memory=[IO.MemoryStream]::new($Bytes,$false)
            $reader=$null
            try{
                $reader=[IO.StreamReader]::new($memory,[Text.Encoding]::UTF8,$true)
                return $reader.ReadToEnd()
            }
            finally{
                if($null -ne $reader){$reader.Dispose()}
                $memory.Dispose()
            }
        }

        function Get-A750P0G1GuidCollisionRows {
            param([object[]]$Entries,[string]$XmlOne,[string]$XmlTwo)
            Assert-A750P0G1GuidEntries -Entries $Entries
            $rows=@()
            foreach($item in $Entries){
                $oneCount=[regex]::Matches($XmlOne,[regex]::Escape($item.Guid),[Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
                $twoCount=[regex]::Matches($XmlTwo,[regex]::Escape($item.Guid),[Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
                $rows+=[pscustomobject]@{
                    ObjectName=$item.Name
                    ProposedGuid=$item.Guid
                    SnapshotOneOccurrences=$oneCount
                    SnapshotTwoOccurrences=$twoCount
                    AbsentFromBothSnapshots=($oneCount -eq 0 -and $twoCount -eq 0)
                }
            }
            Assert-A750P0G1ResultRows -Rows $rows -Expected @(Get-A750P0G1ExpectedGuidEntries)
            return $rows
        }

        function Assert-A750P0G1ResultRows {
            param([object[]]$Rows,[object[]]$Expected,[switch]$RequireAbsent)
            if(@($Rows).Count -ne 6 -or @($Expected).Count -ne 6){
                throw 'A750P0G1_ABORT_RESULT_ROW_COUNT'
            }
            $seenNames=@{}
            $seenGuids=@{}
            foreach($row in $Rows){
                if($null -eq $row -or
                   $null -eq $row.PSObject.Properties['ObjectName'] -or
                   $null -eq $row.PSObject.Properties['ProposedGuid'] -or
                   $null -eq $row.PSObject.Properties['SnapshotOneOccurrences'] -or
                   $null -eq $row.PSObject.Properties['SnapshotTwoOccurrences'] -or
                   $null -eq $row.PSObject.Properties['AbsentFromBothSnapshots']){
                    throw 'A750P0G1_ABORT_RESULT_ROW_SHAPE'
                }
                if($row.ObjectName -isnot [string] -or $row.ProposedGuid -isnot [string]){
                    throw 'A750P0G1_ABORT_RESULT_ROW_ID_TYPE'
                }
                $match=@($Expected | Where-Object {$_.Name -ceq $row.ObjectName})
                if($match.Count -ne 1 -or $row.ProposedGuid -cne $match[0].Guid -or
                   $seenNames.ContainsKey($row.ObjectName) -or $seenGuids.ContainsKey($row.ProposedGuid)){
                    throw 'A750P0G1_ABORT_RESULT_ROW_IDENTITY'
                }
                $seenNames[$row.ObjectName]=$true
                $seenGuids[$row.ProposedGuid]=$true
                foreach($count in @($row.SnapshotOneOccurrences,$row.SnapshotTwoOccurrences)){
                    if(($count -isnot [int] -and $count -isnot [long]) -or $count -lt 0){
                        throw 'A750P0G1_ABORT_RESULT_OCCURRENCE_COUNT'
                    }
                }
                $absent=($row.SnapshotOneOccurrences -eq 0 -and $row.SnapshotTwoOccurrences -eq 0)
                if($row.AbsentFromBothSnapshots -isnot [bool] -or $row.AbsentFromBothSnapshots -ne $absent){
                    throw 'A750P0G1_ABORT_RESULT_ABSENCE_FLAG'
                }
                if($RequireAbsent -and -not $absent){throw 'A750P0G1_ABORT_GUID_COLLISION'}
            }
        }
        $ProposedGuids=@(ConvertFrom-A750P0G1GuidJson -Json $ProposedJson)
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $stage=Join-Path $env:LOCALAPPDATA 'CNG-A750O2-WfpStateStability-20261029'
        $oldStage=Join-Path $env:LOCALAPPDATA 'CNG-A750O-WfpStateStability'
        $onePath=Join-Path $stage 'wfpstate-01.xml'
        $twoPath=Join-Path $stage 'wfpstate-02.xml'
        $target=Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
        $nonTarget=Join-Path $env:LOCALAPPDATA 'CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe'
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
           $cs.Manufacturer -cne 'Microsoft Corporation' -or
           $cs.Model -cne 'Virtual Machine' -or
           [string]$os.BuildNumber -ne '26300' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           -not (Test-Path -LiteralPath $stage -PathType Container) -or
           -not (Test-Path -LiteralPath $oldStage -PathType Container)){
            throw 'A750P0G1_ABORT_GUEST_IDENTITY_OR_EVIDENCE'
        }
        foreach($p in @($onePath,$twoPath)){
            if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'A750P0G1_ABORT_SNAPSHOT_MISSING'}
        }
        $oneFile=Get-Item -LiteralPath $onePath -ErrorAction Stop
        $twoFile=Get-Item -LiteralPath $twoPath -ErrorAction Stop
        $oneHash=(Get-FileHash -LiteralPath $onePath -Algorithm SHA256 -ErrorAction Stop).Hash
        $twoHash=(Get-FileHash -LiteralPath $twoPath -Algorithm SHA256 -ErrorAction Stop).Hash
        if($oneHash -cne $HashOne -or $twoHash -cne $HashTwo -or
           $oneFile.Length -ne 1782883 -or $twoFile.Length -ne 1782883){
            throw 'A750P0G1_ABORT_SNAPSHOT_PIN_MISMATCH'
        }
        if(-not (Test-Path -LiteralPath $target -PathType Leaf) -or
           -not (Test-Path -LiteralPath $nonTarget -PathType Leaf)){
            throw 'A750P0G1_ABORT_PROBE_MISSING'
        }
        $targetHash=(Get-FileHash -LiteralPath $target -Algorithm SHA256 -ErrorAction Stop).Hash
        $nonTargetHash=(Get-FileHash -LiteralPath $nonTarget -Algorithm SHA256 -ErrorAction Stop).Hash
        if($targetHash -cne '9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF' -or
           $nonTargetHash -cne 'E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE' -or
           @(Get-Process -Name 'CNG-LabProbe','CNG-NonTargetProbe' -ErrorAction SilentlyContinue).Count -ne 0){
            throw 'A750P0G1_ABORT_PROBE_IDENTITY_OR_RUNNING'
        }
        $oneBytes=[IO.File]::ReadAllBytes($onePath)
        $twoBytes=[IO.File]::ReadAllBytes($twoPath)
        $xmlOne=ConvertFrom-A750P0G1SnapshotBytes -Bytes $oneBytes -ExpectedHash $HashOne -ExpectedLength 1782883
        $xmlTwo=ConvertFrom-A750P0G1SnapshotBytes -Bytes $twoBytes -ExpectedHash $HashTwo -ExpectedLength 1782883
        $collisionRows=@(Get-A750P0G1GuidCollisionRows -Entries $ProposedGuids -XmlOne $xmlOne -XmlTwo $xmlTwo)
        # Recheck disk evidence after analysis. The search itself used hash-verified buffers.
        if((Get-FileHash -LiteralPath $onePath -Algorithm SHA256 -ErrorAction Stop).Hash -cne $HashOne -or
           (Get-FileHash -LiteralPath $twoPath -Algorithm SHA256 -ErrorAction Stop).Hash -cne $HashTwo -or
           (Get-Item -LiteralPath $onePath -ErrorAction Stop).Length -ne 1782883 -or
           (Get-Item -LiteralPath $twoPath -ErrorAction Stop).Length -ne 1782883){
            throw 'A750P0G1_ABORT_SNAPSHOT_CHANGED_DURING_ANALYSIS'
        }
        [pscustomobject][ordered]@{
            GuestBuild=[string]$os.BuildNumber
            GuestComputerName=$cs.Name
            GuestUTC=[DateTime]::UtcNow.ToString('o')
            GuestLocalTime=(Get-Date).ToString('o')
            GuestTimeZone=(Get-TimeZone).Id
            GuestPhysicalNICs=@(Get-NetAdapter -Physical -ErrorAction Stop).Count
            SnapshotOneSHA256=$oneHash
            SnapshotTwoSHA256=$twoHash
            SnapshotBytesEach=1782883
            TargetProbeSHA256=$targetHash
            NonTargetProbeSHA256=$nonTargetHash
            ProposedGuidCount=$ProposedGuids.Count
            CollisionResultCount=$collisionRows.Count
            SnapshotHashesReverifiedAfterAnalysis=$true
            ProposedGuidCollisionResults=$collisionRows
            AllProposedGuidsAbsentFromBothSnapshots=(@($collisionRows | Where-Object {-not $_.AbsentFromBothSnapshots}).Count -eq 0)
            OriginalFailureEvidencePreserved=(Test-Path -LiteralPath $oldStage -PathType Container)
            WfpEngineOpened=$false
            WfpPolicyWrites=0
            WfpOptionWrites=0
            NetworkProbes=0
            GuestFilesChanged=0
        }
    }
    if($null -eq $result -or @($result).Count -ne 1 -or $result -isnot [pscustomobject]){
        throw 'A750P0G1_ABORT_GUEST_RESULT_SHAPE'
    }
    Write-Host 'A750P0G1_READONLY_PREFLIGHT_BEGIN'
    $result | ConvertTo-Json -Depth 6
    Write-Host 'A750P0G1_READONLY_PREFLIGHT_END'
    Assert-A750P0G1ResultRows -Rows @($result.ProposedGuidCollisionResults) -Expected $proposed -RequireAbsent
    if($result.ProposedGuidCount -isnot [int] -or $result.CollisionResultCount -isnot [int] -or
       $result.ProposedGuidCount -ne 6 -or $result.CollisionResultCount -ne 6 -or
       $result.AllProposedGuidsAbsentFromBothSnapshots -isnot [bool] -or
       -not $result.AllProposedGuidsAbsentFromBothSnapshots -or
       $result.SnapshotHashesReverifiedAfterAnalysis -isnot [bool] -or
       -not $result.SnapshotHashesReverifiedAfterAnalysis -or
       $result.GuestPhysicalNICs -isnot [int] -or $result.GuestPhysicalNICs -ne 0 -or
       $result.OriginalFailureEvidencePreserved -isnot [bool] -or
       -not $result.OriginalFailureEvidencePreserved){
        throw 'A750P0G1_ABORT_COLLISION_OR_ISOLATION_GUARD'
    }
    Write-Host 'A750P0G1_PROPOSED_GUIDS_ABSENT_FROM_BASELINE=True'
    Write-Host 'A750P0G1_NO_WFP_POLICY_OR_OPTION_WRITES=True'
    Write-Host 'A750P0G1_NO_NETWORK_PROBES=True'
    Write-Host 'A750P0G1_GUEST_FILES_UNCHANGED=True'
}
finally{
    try{
        if($null -ne $session){Remove-PSSession -Session $session -ErrorAction Stop}
    }
    finally{
        # A terminating session-cleanup error must not skip the final HOST guard.
        Assert-A750P0G1HostGuard
        Write-Host 'A750P0G1_HOST_GUEST_ISOLATION_UNCHANGED=True'
        Write-Host 'A750P0G1_FINAL_HOST_GUARD_PASSED=True'
    }
}
Write-Host 'A750P0G1_PREFLIGHT_COMPLETED=True'
Write-Host 'A750P0G1_PRODUCTION_NO_GO=True'
