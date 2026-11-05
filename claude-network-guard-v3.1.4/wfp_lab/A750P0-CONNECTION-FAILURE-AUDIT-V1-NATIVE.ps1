# Lazy, narrow Guest audit backend. Dot-sourcing only defines functions.
# No HOST invocation, command execution, policy clear, or policy-wide restore.
# Audit APIs: https://learn.microsoft.com/windows/win32/api/ntsecapi/
Set-StrictMode -Version Latest

function Initialize-CFA1Native {
    if ('CngCfa1.Native' -as [type]) { return }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'CFA1_WINDOWS_REQUIRED' }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
namespace CngCfa1 {
 public sealed class Snapshot {
  public uint ConnectionRaw, PacketDropRaw, EffectiveRaw;
  public string UserSid;
 }
 public sealed class HeldProcess : IDisposable {
  internal IntPtr Handle;
  public int Pid { get; internal set; }
  public string CreatedFileTime { get; internal set; }
  public string ImagePath { get; internal set; }
  public bool IsAlive() {
   if (Handle == IntPtr.Zero) throw new InvalidOperationException("CFA1_CLOSED_PROCESS_HANDLE");
   uint value = Native.WaitForSingleObject(Handle, 0);
   if (value == 0) return false;
   if (value == 258) return true;
   throw new Win32Exception(Marshal.GetLastWin32Error(), "CFA1_PROCESS_WAIT");
  }
  public void Dispose() { if (Handle != IntPtr.Zero) { Native.CloseHandle(Handle); Handle = IntPtr.Zero; } }
 }
 public static class Native {
  // These are the only subcategories this backend can query. Only Connection can be set.
  private static readonly Guid Connection = new Guid("0CCE9226-69AE-11D9-BED3-505054503030");
  private static readonly Guid PacketDrop = new Guid("0CCE9225-69AE-11D9-BED3-505054503030");
  [StructLayout(LayoutKind.Sequential)] private struct AuditPolicy { public Guid Subcategory; public uint Options; public Guid Category; }
  [StructLayout(LayoutKind.Sequential)] private struct Luid { public uint Low; public int High; }
  [StructLayout(LayoutKind.Sequential)] private struct TokenPrivileges { public uint Count; public Luid Privilege; public uint Attributes; }
  [StructLayout(LayoutKind.Sequential)] private struct FileTime { public uint Low, High; public ulong Value { get { return ((ulong)High << 32) | Low; } } }
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.U1)]
  private static extern bool AuditQuerySystemPolicy(ref Guid ids, uint count, out IntPtr policy);
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.U1)]
  private static extern bool AuditComputeEffectivePolicyByToken(IntPtr token, ref Guid ids, uint count, out IntPtr policy);
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.U1)]
  private static extern bool AuditSetSystemPolicy(ref AuditPolicy policy, uint count);
  [DllImport("advapi32.dll")] private static extern void AuditFree(IntPtr buffer);
  [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentThread();
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool OpenThreadToken(IntPtr thread, uint access, bool openAsSelf, out IntPtr token);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool LookupPrivilegeValue(string system, string name, out Luid value);
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges value, uint size, out TokenPrivileges previous, out uint returned);
  [DllImport("advapi32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr information, uint length, out uint needed);
  [DllImport("kernel32.dll", SetLastError=true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool GetProcessTimes(IntPtr process, out FileTime created, out FileTime exited, out FileTime kernel, out FileTime user);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref uint length);
  [DllImport("kernel32.dll", SetLastError=true)] internal static extern uint WaitForSingleObject(IntPtr process, uint milliseconds);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool CloseHandle(IntPtr handle);
  private static Exception Error(string where) { return new Win32Exception(Marshal.GetLastWin32Error(), where); }
  private static uint Validate(uint raw) { if (raw > 4) throw new InvalidOperationException("CFA1_UNSUPPORTED_AUDIT_MASK"); return raw; }
  private static uint Semantic(uint raw) { return Validate(raw) == 4 ? 0 : raw; }
  private static IntPtr ActualToken() {
   IntPtr token;
   if (OpenThreadToken(GetCurrentThread(), 8, true, out token)) return token;
   if (Marshal.GetLastWin32Error() != 1008) throw Error("CFA1_THREAD_TOKEN");
   if (!OpenProcessToken(GetCurrentProcess(), 8, out token)) throw Error("CFA1_PROCESS_TOKEN");
   return token;
  }
  private static uint Query(Guid id, IntPtr token, bool effective) {
   IntPtr buffer = IntPtr.Zero;
   try {
    bool ok = effective ? AuditComputeEffectivePolicyByToken(token, ref id, 1, out buffer) : AuditQuerySystemPolicy(ref id, 1, out buffer);
    if (!ok) throw Error(effective ? "CFA1_EFFECTIVE_QUERY" : "CFA1_SYSTEM_QUERY");
    if (buffer == IntPtr.Zero) throw new InvalidOperationException("CFA1_NULL_AUDIT_QUERY");
    AuditPolicy row = (AuditPolicy)Marshal.PtrToStructure(buffer, typeof(AuditPolicy));
    if (row.Subcategory != id) throw new InvalidOperationException("CFA1_RETURNED_GUID_MISMATCH");
    return Validate(row.Options);
   } finally { if (buffer != IntPtr.Zero) AuditFree(buffer); }
  }
  private static bool SecurityPrivilegeEnabled(IntPtr token, Luid wanted) {
   uint needed; GetTokenInformation(token, 3, IntPtr.Zero, 0, out needed);
   if (needed < 4 || needed > 1048576) throw new InvalidOperationException("CFA1_PRIVILEGE_BUFFER");
   IntPtr buffer = Marshal.AllocHGlobal((int)needed);
   try {
    if (!GetTokenInformation(token, 3, buffer, needed, out needed)) throw Error("CFA1_QUERY_PRIVILEGES");
    int count = Marshal.ReadInt32(buffer);
    if (count < 0 || 4L + count * 12L > needed) throw new InvalidOperationException("CFA1_PRIVILEGE_COUNT");
    for (int i = 0; i < count; i++) {
     int offset = 4 + i * 12;
     if ((uint)Marshal.ReadInt32(buffer, offset) == wanted.Low && Marshal.ReadInt32(buffer, offset + 4) == wanted.High)
      return (Marshal.ReadInt32(buffer, offset + 8) & 2) != 0;
    }
    return false;
   } finally { Marshal.FreeHGlobal(buffer); }
  }
  // Read queries may retry access denied with a scoped process privilege. Set
  // requires capability first and dispatches its single native mutation once.
  private static T WithPrivilege<T>(Func<T> operation, bool requirePrivilege) {
   if (!requirePrivilege) {
    try { return operation(); } catch (Win32Exception ex) { if (ex.NativeErrorCode != 5) throw; }
   }
   IntPtr token = IntPtr.Zero; TokenPrivileges previous = new TokenPrivileges(); bool adjusted = false;
   Exception primary = null; T result = default(T);
   try {
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw Error("CFA1_PRIVILEGE_TOKEN");
    Luid luid; if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out luid)) throw Error("CFA1_PRIVILEGE_LOOKUP");
    if (!SecurityPrivilegeEnabled(token, luid)) {
     TokenPrivileges wanted = new TokenPrivileges { Count = 1, Privilege = luid, Attributes = 2 };
     uint returned;
     if (!AdjustTokenPrivileges(token, false, ref wanted, (uint)Marshal.SizeOf(typeof(TokenPrivileges)), out previous, out returned)) throw Error("CFA1_PRIVILEGE_ENABLE");
     int code = Marshal.GetLastWin32Error();
     adjusted = true;
     if (code != 0) throw new Win32Exception(code, "CFA1_PRIVILEGE_NOT_ASSIGNED");
    }
    result = operation();
   } catch (Exception ex) { primary = ex; }
   finally {
    if (adjusted) {
     TokenPrivileges ignored; uint returned;
     bool ok = AdjustTokenPrivileges(token, false, ref previous, (uint)Marshal.SizeOf(typeof(TokenPrivileges)), out ignored, out returned);
     int code = Marshal.GetLastWin32Error();
     if (!ok || code != 0) {
      Exception cleanup = new Win32Exception(code, "CFA1_PRIVILEGE_RESTORE");
      primary = primary == null ? cleanup : new AggregateException("CFA1_PRIMARY_AND_PRIVILEGE_CLEANUP", primary, cleanup);
     }
    }
    if (token != IntPtr.Zero) CloseHandle(token);
   }
   if (primary != null) throw primary;
   return result;
  }
  public static void AssertRestoreCapability() { WithPrivilege(delegate { return true; }, true); }
  public static Snapshot ReadSnapshot() {
   return WithPrivilege(delegate {
    IntPtr token = ActualToken();
    try {
     using (WindowsIdentity identity = new WindowsIdentity(token)) {
      if (identity.User == null) throw new InvalidOperationException("CFA1_TOKEN_SID_MISSING");
      return new Snapshot { ConnectionRaw = Query(Connection, token, false), PacketDropRaw = Query(PacketDrop, token, false), EffectiveRaw = Query(Connection, token, true), UserSid = identity.User.Value };
     }
    } finally { CloseHandle(token); }
   }, false);
  }
  public static void SetConnection(int semantic) {
   if (semantic < 0 || semantic > 3) throw new ArgumentOutOfRangeException("semantic");
   WithPrivilege(delegate {
    uint current = Semantic(Query(Connection, IntPtr.Zero, false));
    if ((current & 1) != ((uint)semantic & 1)) throw new InvalidOperationException("CFA1_SUCCESS_BIT_MUST_BE_PRESERVED");
    // 0 is UNCHANGED in the setter. Explicit NONE(4) is required for disabled restoration.
    AuditPolicy policy = new AuditPolicy { Subcategory = Connection, Options = semantic == 0 ? 4u : (uint)semantic, Category = Guid.Empty };
    if (!AuditSetSystemPolicy(ref policy, 1)) throw Error("CFA1_CONNECTION_SET");
    return true;
   }, true);
  }
  // Capture inside C#: PowerShell converts $null string arguments to empty strings.
  // Keep expected-identity comparisons in OpenHeld strict for every caller.
  public static HeldProcess CaptureCurrent() {
   using (System.Diagnostics.Process process = System.Diagnostics.Process.GetCurrentProcess()) {
    return OpenHeld(process.Id, null, null);
   }
  }
  public static HeldProcess OpenHeld(int pid, string expectedCreated, string expectedPath) {
   if (pid <= 0) throw new ArgumentOutOfRangeException("pid");
   IntPtr handle = OpenProcess(0x00101000, false, pid);
   if (handle == IntPtr.Zero) throw Error("CFA1_OPEN_EXACT_PROCESS");
   try {
    FileTime created, exited, kernel, user;
    if (!GetProcessTimes(handle, out created, out exited, out kernel, out user)) throw Error("CFA1_PROCESS_TIMES");
    string birth = created.Value.ToString(CultureInfo.InvariantCulture);
    StringBuilder image = new StringBuilder(32768); uint length = (uint)image.Capacity;
    if (!QueryFullProcessImageName(handle, 0, image, ref length)) throw Error("CFA1_PROCESS_IMAGE");
    string path = image.ToString();
    if (expectedCreated != null && birth != expectedCreated) throw new InvalidOperationException("CFA1_PROCESS_CREATION_MISMATCH");
    if (expectedPath != null && !String.Equals(path, expectedPath, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("CFA1_PROCESS_IMAGE_MISMATCH");
    HeldProcess held = new HeldProcess { Handle = handle, Pid = pid, CreatedFileTime = birth, ImagePath = path };
    if (!held.IsAlive()) throw new InvalidOperationException("CFA1_PROCESS_ALREADY_EXITED");
    handle = IntPtr.Zero; return held;
   } finally { if (handle != IntPtr.Zero) CloseHandle(handle); }
  }
 }
}
'@ -ErrorAction Stop
}

function ConvertTo-CFA1Semantic {
    param($Raw)
    if ($Raw -isnot [ValueType] -or $Raw -is [bool] -or [decimal]$Raw -ne [Math]::Floor([decimal]$Raw) -or [decimal]$Raw -lt 0 -or [decimal]$Raw -gt 4) { throw 'CFA1_AUDIT_MASK' }
    if ([int]$Raw -eq 4) { return 0 }; return [int]$Raw
}
function Get-CFA1PolicySnapshot {
    Initialize-CFA1Native
    $value=[CngCfa1.Native]::ReadSnapshot()
    $actual=[Security.Principal.WindowsIdentity]::GetCurrent()
    try { if ($actual.User.Value -cne $value.UserSid) { throw 'CFA1_ACTUAL_TOKEN_SID_MISMATCH' } } finally { $actual.Dispose() }
    return [pscustomobject][ordered]@{
        ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030'; ConnectionRaw=[int]$value.ConnectionRaw
        ConnectionSemantic=(ConvertTo-CFA1Semantic $value.ConnectionRaw)
        PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030'; PacketDropRaw=[int]$value.PacketDropRaw
        PacketDropSemantic=(ConvertTo-CFA1Semantic $value.PacketDropRaw)
        EffectiveRaw=[int]$value.EffectiveRaw; EffectiveSemantic=(ConvertTo-CFA1Semantic $value.EffectiveRaw)
        UserSid=$value.UserSid; CapturedUtc=[DateTime]::UtcNow.ToString('o')
    }
}
function Assert-CFA1Snapshot {
    param($Snapshot)
    if ($null -eq $Snapshot) { throw 'CFA1_SNAPSHOT_MISSING' }
    $names=@('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')
    if (@($Snapshot.PSObject.Properties).Count -ne $names.Count) { throw 'CFA1_SNAPSHOT_SHAPE' }
    foreach ($name in $names) { if (@($Snapshot.PSObject.Properties.Name) -cnotcontains $name) { throw 'CFA1_SNAPSHOT_SHAPE' } }
    foreach ($name in @('ConnectionGuid','PacketDropGuid','UserSid','CapturedUtc')) { if ($Snapshot.$name -isnot [string]) { throw 'CFA1_SNAPSHOT_STRING_TYPE' } }
    if ($Snapshot.ConnectionGuid -cne '0CCE9226-69AE-11D9-BED3-505054503030' -or $Snapshot.PacketDropGuid -cne '0CCE9225-69AE-11D9-BED3-505054503030' -or $Snapshot.UserSid -cnotmatch '^S-1-5-[0-9-]+$') { throw 'CFA1_SNAPSHOT_IDENTITY' }
    foreach ($pair in @(@('ConnectionRaw','ConnectionSemantic'),@('PacketDropRaw','PacketDropSemantic'),@('EffectiveRaw','EffectiveSemantic'))) {
        $semantic=ConvertTo-CFA1Semantic $Snapshot.($pair[0])
        if ($Snapshot.($pair[1]) -isnot [ValueType] -or $Snapshot.($pair[1]) -is [bool] -or [decimal]$Snapshot.($pair[1]) -ne $semantic) { throw 'CFA1_SNAPSHOT_SEMANTIC' }
    }
    $time=[DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$Snapshot.CapturedUtc,[ref]$time)) { throw 'CFA1_SNAPSHOT_TIME' }
}
function Set-CFA1ConnectionPolicy {
    param([Parameter(Mandatory=$true)][ValidateRange(0,3)][int]$Semantic)
    Assert-CFA1GuestGuard -ExpectedGuestSid 'S-1-5-21-3004590264-1843702673-2202981626-1001'
    Initialize-CFA1Native
    [CngCfa1.Native]::SetConnection($Semantic)
}
function Test-CFA1RestoreCapability {
    Initialize-CFA1Native
    [CngCfa1.Native]::AssertRestoreCapability()
    return $true
}
function Get-CFA1LeaseSemantic {
    param([Parameter(Mandatory=$true)]$Snapshot)
    Assert-CFA1Snapshot $Snapshot
    return ([int]$Snapshot.ConnectionSemantic -bor 2)
}
function Get-CFA1RestoreDecision {
    param([ValidateRange(0,3)][int]$CurrentSemantic,[ValidateRange(0,3)][int]$OriginalSemantic,[ValidateRange(0,3)][int]$LeaseSemantic)
    if ($LeaseSemantic -ne ($OriginalSemantic -bor 2)) { throw 'CFA1_INVALID_LEASE_MASK' }
    if ($CurrentSemantic -eq $OriginalSemantic) { return 'AlreadyOriginal' }
    if ($CurrentSemantic -eq $LeaseSemantic) { return 'RestoreLease' }
    return 'ExternalDrift'
}
function Restore-CFA1ConnectionPolicy {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Before,[Parameter(Mandatory=$true)][ValidateRange(0,3)][int]$LeaseSemantic,
        [string]$PrimaryError='', [bool]$AllowSet=$true, [scriptblock]$Query={Get-CFA1PolicySnapshot}, [scriptblock]$Set={param($value) Set-CFA1ConnectionPolicy -Semantic $value})
    Assert-CFA1Snapshot $Before
    if ($LeaseSemantic -ne (Get-CFA1LeaseSemantic $Before)) { throw 'CFA1_INVALID_LEASE_MASK' }
    $errors=New-Object 'Collections.Generic.List[string]';$decision='Unknown';$setAttempted=$false;$final=$null;$restored=$false;$packetUnchanged=$false
    try {
        $current=& $Query; Assert-CFA1Snapshot $current
        if ($current.UserSid -cne $Before.UserSid) { throw 'CFA1_RESTORE_CURRENT_SID' }
        $decision=Get-CFA1RestoreDecision $current.ConnectionSemantic $Before.ConnectionSemantic $LeaseSemantic
        if ($decision -ceq 'ExternalDrift') { throw 'CFA1_RESTORE_EXTERNAL_DRIFT' }
        if ($decision -ceq 'RestoreLease') {
            if (-not $AllowSet) { throw 'CFA1_RESTORE_LEASE_NOT_OWNED' }
            $setAttempted=$true
            $setResult=& $Set ([int]$Before.ConnectionSemantic)
            if ($setResult -is [bool] -and -not $setResult) { throw 'CFA1_RESTORE_SET_RETURNED_FALSE' }
        }
    } catch { $errors.Add([string]$_.Exception.Message) }
    # A FALSE/throwing setter may have changed state. Always query independently;
    # never infer restoration from its return value or replace either error.
    try {
        $final=& $Query; Assert-CFA1Snapshot $final
        $packetUnchanged=($final.PacketDropRaw -eq $Before.PacketDropRaw -and $final.PacketDropSemantic -eq $Before.PacketDropSemantic)
        $restored=($final.UserSid -ceq $Before.UserSid -and $final.ConnectionSemantic -eq $Before.ConnectionSemantic -and $final.EffectiveSemantic -eq $Before.EffectiveSemantic -and $packetUnchanged)
        if (-not $restored) { $errors.Add('CFA1_RESTORE_FINAL_MISMATCH') }
    } catch { $final=$null;$errors.Add([string]$_.Exception.Message) }
    return [pscustomobject][ordered]@{
        Success=($restored -and $errors.Count -eq 0 -and [string]::IsNullOrEmpty($PrimaryError));PolicyRestored=$restored;Restored=$restored
        PacketDropUnchanged=$packetUnchanged;Decision=$decision;SetAttempted=$setAttempted
        PrimaryError=$(if ([string]::IsNullOrEmpty($PrimaryError)) {$null} else {$PrimaryError})
        CleanupErrors=@($errors.ToArray());FinalSnapshot=$final;Final=$final
    }
}
function Get-CFA1CurrentProcessIdentity {
    Initialize-CFA1Native
    $held=[CngCfa1.Native]::CaptureCurrent()
    try { return [pscustomobject][ordered]@{Pid=$held.Pid;CreatedFileTime=$held.CreatedFileTime;ImagePath=$held.ImagePath} } finally { $held.Dispose() }
}
function Open-CFA1ProcessIdentity {
    param([Parameter(Mandatory=$true)]$Identity)
    if ($Identity.Pid -isnot [ValueType] -or $Identity.Pid -is [bool] -or [decimal]$Identity.Pid -ne [Math]::Floor([decimal]$Identity.Pid) -or [long]$Identity.Pid -le 0 -or [long]$Identity.Pid -gt [int]::MaxValue -or
        $Identity.CreatedFileTime -isnot [string] -or $Identity.ImagePath -isnot [string] -or
        $Identity.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or [string]::IsNullOrWhiteSpace($Identity.ImagePath)) { throw 'CFA1_PROCESS_IDENTITY' }
    Initialize-CFA1Native
    return [CngCfa1.Native]::OpenHeld([int]$Identity.Pid,[string]$Identity.CreatedFileTime,[string]$Identity.ImagePath)
}
function Test-CFA1ProcessIdentity { param([Parameter(Mandatory=$true)]$Held); return $Held.IsAlive() }
function Close-CFA1ProcessIdentity { param([Parameter(Mandatory=$true)]$Held); $Held.Dispose() }
function Assert-CFA1GuestGuard {
    param([Parameter(Mandatory=$true)][string]$ExpectedGuestSid)
    if ($ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001') { throw 'CFA1_FIXED_GUEST_SID' }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'CFA1_WINDOWS_GUEST_REQUIRED' }
    $system=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal=New-Object Security.Principal.WindowsPrincipal($identity)
        if ($system.Manufacturer -cne 'Microsoft Corporation' -or $system.Model -cne 'Virtual Machine' -or
            $env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or [string]$os.BuildNumber -cne '26300' -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
            -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            [TimeZoneInfo]::Local.Id -cne 'China Standard Time' -or $identity.User.Value -cne $ExpectedGuestSid) { throw 'CFA1_NOT_EXACT_OFFLINE_GUEST' }
    } finally { $identity.Dispose() }
}
