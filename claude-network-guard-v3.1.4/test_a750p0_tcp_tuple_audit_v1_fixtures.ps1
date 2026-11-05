# Constructed test-only records. These are not actual build/AppID receipts.
function New-TcpTupleTestDescriptor {
    $tools=@()
    foreach($role in @('Target','NonTarget')){
        $sha='A'*64;$appid='B'*64;if($role -ceq 'NonTarget'){$sha='C'*64;$appid='D'*64}
        $tools+=,[pscustomobject][ordered]@{Role=$role
            Path=('C:\Users\Kleecat\AppData\Local\CNG-A750P0-Diagnostic-Preparation-'+('4'*32)+'\build\CNG-TcpTupleProbe-Diagnostic-V1-'+$role+'.exe')
            Bytes=65536;Sha256=$sha;AppIdBytes=256;AppIdSha256=$appid}
    }
    $driver=Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1') -Algorithm SHA256
    return [pscustomobject][ordered]@{BuildNonce=('3'*32)
        RequestRoot=('C:\Users\Kleecat\AppData\Local\CNG-A750P0-TcpTuple-Diagnostic-V1-Package-'+('3'*32))
        RequestSha256=('1'*64);DriverSha256=$driver.Hash;BuildResultSha256=('2'*64);ExeSha256=('3'*64)
        ReaderSha256='CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C'
        StaticReceiptSha256=('5'*64);SourceManifestSha256=('6'*64);ToolBindings=$tools}
}
function New-TcpTupleTestReceipt {
    param($Descriptor)
    $rows=@();for($i=0;$i -lt 19;$i++){$rows+=,[pscustomobject]@{Name=('constructed-'+$i);Bytes=1;Sha256=('A'*64)}}
    return [pscustomobject][ordered]@{schema='CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_REVIEW_V1';mode='BuildOnly';build_nonce=$Descriptor.BuildNonce
        request_sha256=$Descriptor.RequestSha256;source_manifest_sha256=$Descriptor.SourceManifestSha256
        exact_build_result_sha256=$Descriptor.BuildResultSha256;exact_exe_sha256=$Descriptor.ExeSha256
        object_format_passed=$true;pe_protections_passed=$true;imports_passed=$true;fixed_stack_frames_passed=$true
        persisted_guest_result_bytes_read_by_reviewer=$false;guest_api_observations_independently_requeried=$false
        host_executed_images=$false;candidate_executed=$false;guest_accessed_by_reviewer=$false;wfp_or_audit_changed_by_reviewer=$false;production_authorized=$false
        tool_bindings=$Descriptor.ToolBindings;sources=$rows}
}
