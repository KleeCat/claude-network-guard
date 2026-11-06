function Invoke-CFA1UdpTuplePostRestoreSecurity {
    param($Result,$Held,$Request)
    $window=$Result.ActiveWindow
    if($Result.NativeCompletion -cne 'Verified' -or $Result.PolicyRestored -ne $true -or
       $Result.WatchdogCompletionVerified -ne $true -or $Result.PacketDropUnchanged -ne $true -or
       $null -eq $window -or $window.Nonce -cne $Request.Nonce -or
       $Result.NativeRunner.ContainmentVerified -ne $true -or $Result.NativeRunner.TimedOut -ne $false -or
       $Result.Native.Command.ExitCode -notin @(2,3)){throw 'UDP_TUPLE_SECURITY_READ_NOT_ADMISSIBLE'}
    $root=$Held.StageRoot
    $pins=New-Object 'Collections.Generic.List[object]'
    try{
        $receiptHashes=@{}
        foreach($name in @('native-completion.json','watchdog-finished.json')){
            $path=Join-Path $root $name;$null=Assert-CFA1GuestPath $path
            $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $pins.Add($pin)
            if($pin.Length -lt 1 -or $pin.Length -gt 1048576){throw 'UDP_TUPLE_SECURITY_RECEIPT_SIZE'}
            $receiptHashes[$name]=Get-CFA1GuestSha256 ([IO.File]::ReadAllBytes($path))
        }
        $readyPath=Join-Path $root 'security-read-ready.json'
        $pendingReady=$readyPath+'.pending'
        $readyHash=Write-CFA1GuestNewJson $pendingReady ([ordered]@{
            Schema='CNG_UDP_TUPLE_V1_SECURITY_READ_READY';Nonce=$Request.Nonce;OperationSha256=$Held.OperationSha256
            NativeCompletionSha256=$receiptHashes['native-completion.json'];WatchdogFinishedSha256=$receiptHashes['watchdog-finished.json']
            StartFileTime=$window.StartFileTime;EndFileTime=$window.EndFileTime;RawStdoutSha256=$window.RawStdoutSha256})
        [IO.File]::Move($pendingReady,$readyPath)
        Add-CFA1GuestFilePin $readyPath $readyHash $pins 4096
        $ack=Join-Path $root 'security-host-restored.json'
        $clock=[Diagnostics.Stopwatch]::StartNew()
        while(-not (Test-Path -LiteralPath $ack -PathType Leaf)){
            if($clock.ElapsedMilliseconds -ge 35000){throw 'UDP_TUPLE_SECURITY_HOST_RESTORE_WAIT_TIMEOUT'}
            Start-Sleep -Milliseconds 50
        }
        if($clock.ElapsedMilliseconds -ge 35000){throw 'UDP_TUPLE_SECURITY_HOST_RESTORE_WAIT_TIMEOUT'}
        $null=Assert-CFA1GuestPath $ack
        $pin=[IO.File]::Open($ack,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $pins.Add($pin)
        if($pin.Length -lt 1 -or $pin.Length -gt 8192){throw 'UDP_TUPLE_SECURITY_HOST_RESTORE_SIZE'}
        $verified=[IO.File]::ReadAllText($ack)|ConvertFrom-CFA1Json
        Assert-CFA1GuestProperties $verified @('Schema','Nonce','OperationSha256','ReadySha256','Snapshot')
        if($verified.Schema -cne 'CNG_UDP_TUPLE_V1_SECURITY_HOST_RESTORED' -or $verified.Nonce -cne $Request.Nonce -or
           $verified.OperationSha256 -cne $Held.OperationSha256 -or $verified.ReadySha256 -cne $readyHash){
            throw 'UDP_TUPLE_SECURITY_HOST_RESTORE_BINDING'
        }
        Assert-CFA1GuestRestoredSnapshot $verified.Snapshot $Result.Before
        Start-Sleep -Milliseconds 2000
        $arguments=@{Window=$window;ExpectedNonce=$Request.Nonce;StageRoot=$root
            ExpectedAdapterSha256=$Request.UdpTupleV1.ReaderSha256;NativeContained=$true;PolicyRestored=$true}
        return Invoke-CngUdpTupleV1ReadSecurity @arguments
    }finally{foreach($pin in $pins){$pin.Dispose()}}
}
