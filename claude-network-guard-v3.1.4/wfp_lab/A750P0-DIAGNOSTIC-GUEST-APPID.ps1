# Read only: identify two exact, already statically reviewed Guest probe files.
# This script never opens a WFP engine, changes WFP/audit, or runs an EXE.
[CmdletBinding()]
param([string]$RequestJson='', [string]$ExpectedRequestSha256='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Get-AppIdSha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') }
    finally { $sha.Dispose() }
}
function Assert-AppIdKeys {
    param($Value,[string[]]$Names)
    if ($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count) { throw 'APPID_EXACT_PROPERTY_SET' }
    foreach($name in $Names) {
        if (@($Value.PSObject.Properties.Name) -cnotcontains $name) { throw 'APPID_EXACT_PROPERTY_SET' }
    }
}
function Assert-AppIdPath {
    param([string]$Path)
    if ($Path.Length -gt 1024 -or $Path -cnotmatch '^C:\\' -or $Path.Substring(2).Contains(':') -or
        $Path -match '[\x00-\x1f\x7f"%!^&|<>]' -or $Path.Contains('/') -or
        $Path -match '[\\](?:[ .]|[^\\]*[ .])(?:[\\]|$)' -or [IO.Path]::GetFullPath($Path) -cne $Path) {
        throw 'APPID_LOCAL_CANONICAL_PATH_REQUIRED'
    }
    $cursor=$Path
    while (-not [string]::IsNullOrEmpty($cursor)) {
        if ((Test-Path -LiteralPath $cursor) -and ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'APPID_REPARSE_PATH_REJECTED'
        }
        $parent=[IO.Path]::GetDirectoryName($cursor)
        if ($parent -ceq $cursor) { break }
        $cursor=$parent
    }
}
function Convert-AppIdRequest {
    param([string]$Json,[string]$ExpectedHash,[string]$LocalAppData)
    $raw=(New-Object Text.UTF8Encoding($false,$true)).GetBytes($Json)
    if ($raw.Length -eq 0 -or $raw.Length -gt 16384 -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$' -or
        (Get-AppIdSha256 $raw) -cne $ExpectedHash) { throw 'APPID_REQUEST_RAW_HASH_OR_SIZE' }
    # The raw request is pinned by the authorized outer action. The host creates
    # its canonical JSON only after rejecting duplicate keys and re-running all
    # three object and image/import checks; no loose PASS record is accepted.
    $request=$Json|ConvertFrom-Json
    Assert-AppIdKeys $request @('Schema','RunNonce','ExportManifestSha256','StaticReviewSha256','SourceReviewSha256','Probes')
    if ($request.Schema -cne 'CNG_A750P0_DIAGNOSTIC_APPID_REQUEST_V1' -or
        $request.RunNonce -cnotmatch '^[0-9a-f]{32}$' -or $request.Probes -isnot [Array] -or $request.Probes.Count -ne 2) { throw 'APPID_REQUEST_BINDING' }
    foreach($name in @('ExportManifestSha256','StaticReviewSha256','SourceReviewSha256')) {
        if ($request.$name -isnot [string] -or $request.$name -cnotmatch '^[A-F0-9]{64}$') { throw 'APPID_REQUEST_BINDING' }
    }
    Assert-AppIdPath $LocalAppData
    if ($LocalAppData -cnotmatch '^C:\\Users\\[^\\]+\\AppData\\Local$') { throw 'APPID_PROFILE_ROOT' }
    $stage=Join-Path $LocalAppData ('CNG-A750P0-Diagnostic-Preparation-'+$request.RunNonce)
    $roles=@('Target','NonTarget')
    for($i=0;$i -lt 2;$i++) {
        $row=$request.Probes[$i]
        Assert-AppIdKeys $row @('Role','Path','Bytes','Sha256')
        $expected=Join-Path (Join-Path $stage 'build') ('CNG-LabProbe-Diagnostic-V2-'+$roles[$i]+'.exe')
        if ($row.Role -cne $roles[$i] -or $row.Path -isnot [string] -or $row.Path -cne $expected -or
            ($row.Bytes -isnot [int] -and $row.Bytes -isnot [long]) -or
            $row.Bytes -ne [long]$row.Bytes -or [long]$row.Bytes -le 0 -or [long]$row.Bytes -gt 2097152 -or
            $row.Sha256 -isnot [string] -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'APPID_REQUEST_PROBE' }
        Assert-AppIdPath $row.Path
    }
    if ($request.Probes[0].Sha256 -ceq $request.Probes[1].Sha256) { throw 'APPID_REQUEST_DISTINCT_PROBES' }
    return $request
}
function Assert-AppIdGuest {
    $system=Get-CimInstance Win32_ComputerSystem
    $os=Get-CimInstance Win32_OperatingSystem
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    if ($system.Manufacturer -cne 'Microsoft Corporation' -or $system.Model -cne 'Virtual Machine' -or
        $env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or [string]$os.BuildNumber -cne '26300' -or
        @(Get-NetAdapter -Physical).Count -ne 0 -or [TimeZoneInfo]::Local.Id -cne 'China Standard Time' -or
        -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'APPID_NOT_EXACT_OFFLINE_GUEST' }
    return $identity.User.Value
}
function Assert-AppIdOwner {
    param([string]$Directory,[string]$Nonce,[string]$Sid)
    $ownerPath=Join-Path $Directory 'owner.json'
    Assert-AppIdPath $ownerPath
    $stream=[IO.File]::Open($ownerPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 4096) { throw 'APPID_OWNER_SIZE' }
        $reader=New-Object IO.StreamReader($stream,(New-Object Text.UTF8Encoding($false,$true)),$true,1024,$true)
        try {$owner=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
        if ($owner.RunNonce -cne $Nonce -or $owner.Sid -cne $Sid -or
            $owner.OperationKind -cne 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION') { throw 'APPID_OWNER_BINDING' }
    } finally { $stream.Dispose() }
}
function Initialize-AppIdNative {
    if ('Cng.DiagnosticAppId.ReadOnly' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
namespace Cng.DiagnosticAppId {
 public sealed class Identity { public uint Bytes; public string Sha256; public uint ApiStatus; }
 public static class ReadOnly {
  [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
  [DllImport("Fwpuclnt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
  static extern uint FwpmGetAppIdFromFileName0([MarshalAs(UnmanagedType.LPWStr)] string file, out IntPtr appId);
  [DllImport("Fwpuclnt.dll",ExactSpelling=true)] static extern void FwpmFreeMemory0(ref IntPtr memory);
  public static Identity Get(string path) {
   IntPtr memory=IntPtr.Zero;
   try {
    uint code=FwpmGetAppIdFromFileName0(path,out memory);
    if(code!=0) throw new InvalidOperationException("APPID_READONLY_API_FAILED:"+code);
    if(memory==IntPtr.Zero) throw new InvalidOperationException("APPID_NULL_BLOB");
    Blob blob=(Blob)Marshal.PtrToStructure(memory,typeof(Blob));
    if(blob.Size<2 || blob.Size>8192 || (blob.Size&1)!=0 || blob.Data==IntPtr.Zero)
     throw new InvalidOperationException("APPID_BLOB_BOUND");
    byte[] bytes=new byte[blob.Size]; Marshal.Copy(blob.Data,bytes,0,bytes.Length);
    using(SHA256 sha=SHA256.Create()) return new Identity {
     Bytes=blob.Size,Sha256=BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-",""),ApiStatus=code
    };
   } finally { if(memory!=IntPtr.Zero) FwpmFreeMemory0(ref memory); }
  }
 }
}
'@
}
function Get-AppIdFileHash {
    param([IO.FileStream]$Stream)
    $Stream.Position=0
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-','') }
    finally { $sha.Dispose() }
}
function Invoke-DiagnosticGuestAppId {
    param([string]$Json,[string]$ExpectedHash)
    $result=[ordered]@{
        Schema='CNG_A750P0_DIAGNOSTIC_APPID_RESULT_V1';RunNonce=$null
        ExportManifestSha256=$null;StaticReviewSha256=$null;SourceReviewSha256=$null;RequestSha256=$ExpectedHash
        Success=$false;PrimaryError=$null;GuestGuardsPassed=$false;Probes=@();ApplicationIdQueryCount=0
        WfpEngineOpenCount=0;WfpChangeCount=0;ToolExecutionCount=0;ProductionAuthorized=$false
    }
    $pins=New-Object 'Collections.Generic.List[IO.FileStream]'
    $rows=New-Object 'Collections.Generic.List[object]'
    try {
        $request=Convert-AppIdRequest $Json $ExpectedHash $env:LOCALAPPDATA
        foreach($name in @('RunNonce','ExportManifestSha256','StaticReviewSha256','SourceReviewSha256')) { $result[$name]=$request.$name }
        $sid=Assert-AppIdGuest
        $directory=Split-Path -Parent (Split-Path -Parent $request.Probes[0].Path)
        Assert-AppIdOwner $directory $request.RunNonce $sid
        foreach($probe in $request.Probes) {
            $pin=[IO.File]::Open($probe.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $pins.Add($pin)
            if ($pin.Length -ne $probe.Bytes -or (Get-AppIdFileHash $pin) -cne $probe.Sha256) { throw 'APPID_PROBE_FILE_CHANGED_BEFORE_QUERY' }
        }
        Initialize-AppIdNative
        for($i=0;$i -lt 2;$i++) {
            $probe=$request.Probes[$i];$result.ApplicationIdQueryCount++
            $identity=[Cng.DiagnosticAppId.ReadOnly]::Get($probe.Path)
            $rows.Add([ordered]@{Role=$probe.Role;Path=$probe.Path;Bytes=[long]$probe.Bytes;Sha256=$probe.Sha256
                AppIdBytes=[long]$identity.Bytes;AppIdSha256=$identity.Sha256;ApiStatus=[long]$identity.ApiStatus})
            if ($pins[$i].Length -ne $probe.Bytes -or (Get-AppIdFileHash $pins[$i]) -cne $probe.Sha256) { throw 'APPID_PROBE_FILE_CHANGED_AFTER_QUERY' }
        }
        if ($rows[0].AppIdSha256 -ceq $rows[1].AppIdSha256) { throw 'APPID_NOT_DISTINCT' }
        $afterSid=Assert-AppIdGuest
        if ($sid -cne $afterSid) { throw 'APPID_GUEST_IDENTITY_CHANGED' }
        Assert-AppIdOwner $directory $request.RunNonce $sid
        $result.GuestGuardsPassed=$true;$result.Success=$true
    } catch {
        $message=[string]$_.Exception.Message
        if ($message.Length -gt 512) { $message=$message.Substring(0,498)+'...[truncated]' }
        $result.PrimaryError=$message
    } finally {
        foreach($pin in $pins) {
            try {$pin.Dispose()}catch{$result.Success=$false;$result.PrimaryError='APPID_PROBE_PIN_DISPOSE_FAILED'}
        }
    }
    $result.Probes=@($rows.ToArray())
    $encoded=(New-Object Text.UTF8Encoding($false)).GetBytes(($result|ConvertTo-Json -Depth 8))
    if ($encoded.Length -gt 16384) { throw 'APPID_RESULT_BOUND_EXCEEDED' }
    return $result
}
# Return one bounded JSON string, preserving an exact payload across remoting
# without adding PSComputerName/RunspaceId properties to the response schema.
(Invoke-DiagnosticGuestAppId $RequestJson $ExpectedRequestSha256)|ConvertTo-Json -Depth 8 -Compress
