function Publish-CFA1UdpTupleHostRestore {
    param($Session,$Jobs,$Cleanup,$Operation,$Before,$PolicyScript,[string]$NativeHash,[string]$RecordPath)
    $stage=$Operation.GuestStageRoot
    $nonce=$Operation.Nonce
    $read=Invoke-CFA1HostBoundedCommand -Session $Session -PendingJobs $Jobs -CleanupErrors $Cleanup -TimeoutSeconds 5 -ArgumentList $stage,$nonce -ScriptBlock {
        param($Root,$Nonce)
        $ErrorActionPreference='Stop'
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-UdpTuple-Audit-V1-'+$Nonce))){
            throw 'UDP_TUPLE_SECURITY_HOST_STAGE'
        }
        $output=[ordered]@{}
        foreach($name in @('security-read-ready.json','watchdog-operation.json','native-completion.json','watchdog-finished.json')){
            $path=Join-Path $Root $name;$cursor=$path
            while($cursor){
                if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UDP_TUPLE_SECURITY_HOST_REPARSE'}
                $cursor=[IO.Path]::GetDirectoryName($cursor)
            }
            $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{
                $limit=1048576;if($name -ceq 'security-read-ready.json'){$limit=4096}
                if($pin.Length -lt 1 -or $pin.Length -gt $limit){throw 'UDP_TUPLE_SECURITY_HOST_EVIDENCE_SIZE'}
                $raw=[IO.File]::ReadAllBytes($path)
                $output[$name]=[Convert]::ToBase64String($raw)
            }finally{$pin.Dispose()}
        }
        return [pscustomobject]$output
    } -ErrorAction Stop
    $docs=@{};$hashes=@{}
    foreach($name in @('security-read-ready.json','watchdog-operation.json','native-completion.json','watchdog-finished.json')){
        $encoded=$read.$name
        if($encoded -isnot [string] -or $encoded.Length -gt 1398104){throw 'UDP_TUPLE_SECURITY_HOST_TRANSPORT'}
        $bytes=[Convert]::FromBase64String($encoded)
        if([Convert]::ToBase64String($bytes) -cne $encoded){throw 'UDP_TUPLE_SECURITY_HOST_TRANSPORT'}
        $hashes[$name]=Get-CFA1HostSha256 $bytes
        $docs[$name]=([Text.UTF8Encoding]::new($false,$true).GetString($bytes)|ConvertFrom-CFA1Json)
    }
    $ready=$docs['security-read-ready.json'];$op=$docs['watchdog-operation.json']
    $completion=$docs['native-completion.json'];$finished=$docs['watchdog-finished.json']
    $opHash=$hashes['watchdog-operation.json']
    Assert-CFA1UdpTupleProperties $ready @('Schema','Nonce','OperationSha256','NativeCompletionSha256',
        'WatchdogFinishedSha256','StartFileTime','EndFileTime','RawStdoutSha256') 'SECURITY_READY'
    if($op.Schema -cne 'CNG_CFA1_WATCHDOG_OPERATION_V1' -or $op.Nonce -cne $nonce -or $op.Mode -cne 'Traffic' -or
       $op.StageRoot -cne $stage -or $op.NativeLibrarySha256 -cne $NativeHash -or
       -not (Test-CFA1HostPolicyRestored $Before $op.Before) -or
       $ready.Schema -cne 'CNG_UDP_TUPLE_V1_SECURITY_READ_READY' -or $ready.Nonce -cne $nonce -or
       $ready.OperationSha256 -cne $opHash -or $ready.NativeCompletionSha256 -cne $hashes['native-completion.json'] -or
       $ready.WatchdogFinishedSha256 -cne $hashes['watchdog-finished.json'] -or
       $ready.RawStdoutSha256 -cnotmatch '^[A-F0-9]{64}$' -or
       $ready.StartFileTime -isnot [string] -or $ready.EndFileTime -isnot [string] -or
       $ready.StartFileTime -cnotmatch '^[1-9][0-9]{0,18}$' -or $ready.EndFileTime -cnotmatch '^[1-9][0-9]{0,18}$' -or
       [uint64]$ready.StartFileTime -gt [uint64]$ready.EndFileTime){
        throw 'UDP_TUPLE_SECURITY_HOST_READY_BINDING'
    }
    if($completion.Schema -cne 'CNG_CFA1_NATIVE_COMPLETION_V1' -or $completion.Nonce -cne $nonce -or
       $completion.OperationSha256 -cne $opHash -or $completion.NativeCompletion -cne 'Verified' -or
       $null -ne $completion.PrimaryError -or @($completion.CleanupErrors).Count){throw 'UDP_TUPLE_SECURITY_HOST_NATIVE_BINDING'}
    foreach($field in @('NativeAttempted','ContainmentVerified','WatchdogOutsideJobBeforeResume','WatchdogOutsideJobAfterEmpty')){
        if($completion.$field -isnot [bool] -or -not $completion.$field){throw 'UDP_TUPLE_SECURITY_HOST_NATIVE_CONTAINMENT'}
    }
    $runner=$completion.RunnerResult
    foreach($field in @('Started','ContainmentVerified','WatchdogIdentityHeld','WatchdogOutsideJobBeforeResume','WatchdogOutsideJobAfterEmpty')){
        if($runner.$field -isnot [bool] -or -not $runner.$field){throw 'UDP_TUPLE_SECURITY_HOST_RUNNER_CONTAINMENT'}
    }
    if($runner.TimedOut -isnot [bool] -or $runner.TimedOut -or
       $null -ne $runner.PrimaryError -or @($runner.CleanupErrors).Count){throw 'UDP_TUPLE_SECURITY_HOST_RUNNER_FAILURE'}
    if($finished.Schema -cne 'CNG_CFA1_WATCHDOG_FINISHED_V1' -or $finished.Nonce -cne $nonce -or
       $finished.OperationSha256 -cne $opHash -or $finished.NativeCompletion -cne 'Verified' -or
       $finished.Success -isnot [bool] -or -not $finished.Success -or
       $finished.Reason -cne 'NormalStop' -or $finished.PolicyRestored -isnot [bool] -or -not $finished.PolicyRestored -or
       $finished.PacketDropUnchanged -isnot [bool] -or -not $finished.PacketDropUnchanged -or
       $null -ne $finished.PrimaryError -or @($finished.CleanupErrors).Count -or
       -not (Test-CFA1HostPolicyRestored $Before $finished.FinalSnapshot)){throw 'UDP_TUPLE_SECURITY_HOST_WATCHDOG_RESTORE'}
    $snapshot=Invoke-CFA1HostBoundedCommand -Session $Session -PendingJobs $Jobs -CleanupErrors $Cleanup -TimeoutSeconds 15 -ScriptBlock $PolicyScript -ArgumentList $stage,$nonce,$NativeHash,$Operation.ExpectedGuestSid,'Observe','','' -ErrorAction Stop
    $snapshot=ConvertTo-CFA1HostSnapshot $snapshot
    if(-not (Test-CFA1HostPolicyRestored $Before $snapshot)){throw 'UDP_TUPLE_SECURITY_HOST_RESTORE_MISMATCH'}
    $readyHash=$hashes['security-read-ready.json']
    $value=[ordered]@{Schema='CNG_UDP_TUPLE_V1_SECURITY_HOST_RESTORED';Nonce=$nonce;OperationSha256=$opHash;
        ReadySha256=$readyHash;Snapshot=$snapshot}
    $bytes=[Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Depth 12 -Compress))
    Write-CFA1HostNewBytes $RecordPath $bytes
    $sha256=Get-CFA1HostSha256 $bytes
    $published=Invoke-CFA1HostBoundedCommand -Session $Session -PendingJobs $Jobs -CleanupErrors $Cleanup -TimeoutSeconds 5 -ArgumentList $stage,$nonce,$readyHash,$sha256,([Convert]::ToBase64String($bytes)) -ScriptBlock {
        param($Root,$Nonce,$ReadyHash,$AckHash,$Base64)
        $ErrorActionPreference='Stop'
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-UdpTuple-Audit-V1-'+$Nonce))){
            throw 'UDP_TUPLE_SECURITY_HOST_STAGE'
        }
        $ready=Join-Path $Root 'security-read-ready.json';$cursor=$ready
        while($cursor){
            if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UDP_TUPLE_SECURITY_HOST_REPARSE'}
            $cursor=[IO.Path]::GetDirectoryName($cursor)
        }
        $held=[IO.File]::Open($ready,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            if($held.Length -lt 1 -or $held.Length -gt 4096 -or (Get-FileHash -LiteralPath $ready -Algorithm SHA256).Hash -cne $ReadyHash){
                throw 'UDP_TUPLE_SECURITY_HOST_READY_CHANGED'
            }
            $raw=[Convert]::FromBase64String($Base64);$sha=[Security.Cryptography.SHA256]::Create()
            try{$actual=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')}finally{$sha.Dispose()}
            if($raw.Length -lt 1 -or $raw.Length -gt 8192 -or $actual -cne $AckHash){throw 'UDP_TUPLE_SECURITY_HOST_ACK_BYTES'}
            $path=Join-Path $Root 'security-host-restored.json';$temporary=$path+'.pending'
            $stream=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$stream.Write($raw,0,$raw.Length);$stream.Flush($true)}finally{$stream.Dispose()}
            [IO.File]::Move($temporary,$path)
            return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }finally{$held.Dispose()}
    } -ErrorAction Stop
    if($published -cne $sha256){throw 'UDP_TUPLE_SECURITY_HOST_ACK_READBACK'}
    return $sha256
}
