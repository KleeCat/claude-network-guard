# New runner for the isolated Connection Failure Audit V1 coordinator.
# Definition-only on dot-source. Add-Type is lazy and completes before audit enable.
# No audit API and no arbitrary entry command are exposed by this script.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Initialize-CFA1NativeRunner {
    if ($null -ne ('Cng.ConnectionFailureAuditV1.NativeJob' -as [type])) { return }
    # Native code supervises the exact frozen V4 cmd/candidate tree. Suspended spawn
    # plus a restricted handle list assigns the exact process tree before its
    # first instruction; KILL_ON_JOB_CLOSE also covers PowerShell interruption.
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
namespace Cng.ConnectionFailureAuditV1 {
 public sealed class JobProcessEvidence {
  public ulong ProcessId; public string State="Listed",ImagePath,Error;
  public bool? IsInOwnedJob; public long? CreationFileTime;
 }
 public sealed class JobResidualEvidence {
  public string Reason,CapturedUtc,Error; public int ProcessLimit=64,ImagePathLimitChars=1024;
  public uint? NumberOfAssignedProcesses,NumberOfProcessIdsInList; public int CapturedProcessCount;
  public bool Truncated; public int? QueryWin32Error;
  public List<JobProcessEvidence> Processes=new List<JobProcessEvidence>();
 }
 public sealed class JobResult {
  public bool Started, TimedOut, ContainmentVerified, WatchdogIdentityHeld, WatchdogOutsideJobBeforeResume, WatchdogOutsideJobAfterEmpty, WatchdogLost, Cancelled;
  public long FinishedFileTime;
  public int ProcessId; public long CreationFileTime;
  public int? ExitCode; public string PrimaryError; public JobResidualEvidence ResidualProcesses;
  public List<string> CleanupErrors = new List<string>();
 }
 public static class NativeJob {
  [StructLayout(LayoutKind.Sequential)] struct SA { public int Length; public IntPtr Descriptor; public int Inherit; }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI {
   public int Size; public string Reserved, Desktop, Title; public int X,Y,XSize,YSize,XCount,YCount,Fill,Flags;
   public short Show, ReservedSize; public IntPtr ReservedData, Input, Output, Error;
  }
  [StructLayout(LayoutKind.Sequential)] struct SIX { public SI Info; public IntPtr Attributes; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr Process,Thread; public int ProcessId,ThreadId; }
  [StructLayout(LayoutKind.Sequential)] struct BASIC_LIMIT {
   public long ProcessTime,JobTime; public uint Flags; public UIntPtr MinWorking,MaxWorking; public uint ActiveLimit;
   public UIntPtr Affinity; public uint Priority,Scheduling;
  }
  [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes; }
  [StructLayout(LayoutKind.Sequential)] struct EXT_LIMIT {
   public BASIC_LIMIT Basic; public IO_COUNTERS Io; public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;
  }
  [StructLayout(LayoutKind.Sequential)] struct ACCOUNTING {
   public long User,Kernel,PeriodUser,PeriodKernel; public uint Faults,Total,Active,Terminated;
  }
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateJobObjectW(IntPtr attributes,string name);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int type,ref EXT_LIMIT value,uint size);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int type,out ACCOUNTING value,uint size,IntPtr returned);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int type,[Out] byte[] value,uint size,out uint returned);
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint processId);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool result);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder name,ref uint size);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr process,uint code);
  [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
  [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out long creation,out long exit,out long kernel,out long user);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFileW(string name,uint access,uint share,ref SA attributes,uint disposition,uint flags,IntPtr template);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessW(string application,StringBuilder command,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr environment,string directory,ref SIX startup,out PI process);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr bytes);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr bytes,IntPtr previous,IntPtr returned);
  [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
  static void Check(bool ok,string operation) { if(!ok) throw new Win32Exception(Marshal.GetLastWin32Error(),operation); }
  static IntPtr File(string path,uint access,uint disposition) {
   SA sa=new SA(); sa.Length=Marshal.SizeOf(typeof(SA)); sa.Inherit=1;
   IntPtr h=CreateFileW(path,access,1,ref sa,disposition,0x80,IntPtr.Zero);
   if(h==new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(),"CreateOwnedCapture"); return h;
  }
  static uint Active(IntPtr job) {
   ACCOUNTING value; Check(QueryInformationJobObject(job,1,out value,(uint)Marshal.SizeOf(typeof(ACCOUNTING)),IntPtr.Zero),"QueryOwnedJob"); return value.Active;
  }
  static bool Drain(IntPtr job) {
   for(int i=0;i<60;i++) { if(Active(job)==0) return true; System.Threading.Thread.Sleep(50); } return Active(job)==0;
  }
  static string Bound(string message) { return message.Length>512 ? message.Substring(0,498)+"...[truncated]" : message; }
  // Pure decoder validates the bounded native list before any returned PID can
  // be opened. ERROR_MORE_DATA retains the supplied prefix, never grows/retries.
  static JobResidualEvidence DecodeProcessIdList(byte[] buffer,int pointerSize,bool succeeded,int error) {
   JobResidualEvidence evidence=new JobResidualEvidence();
   evidence.QueryWin32Error=succeeded ? (int?)null : error;
   if(!succeeded && error!=234) { evidence.Error="OWNED_JOB_PROCESS_LIST_QUERY_FAILED:"+error; return evidence; }
   if((pointerSize!=4 && pointerSize!=8) || buffer==null || buffer.Length!=8+64*pointerSize) {
    evidence.Error="OWNED_JOB_PROCESS_LIST_BUFFER_INVALID"; return evidence;
   }
   uint assigned=BitConverter.ToUInt32(buffer,0),listed=BitConverter.ToUInt32(buffer,4);
   evidence.NumberOfAssignedProcesses=assigned; evidence.NumberOfProcessIdsInList=listed;
   evidence.Truncated=assigned>listed || !succeeded;
   if(listed>64 || listed>assigned) { evidence.Error="OWNED_JOB_PROCESS_LIST_COUNTS_INVALID"; return evidence; }
   HashSet<ulong> seen=new HashSet<ulong>();
   for(int i=0;i<(int)listed;i++) {
    ulong id=pointerSize==8 ? BitConverter.ToUInt64(buffer,8+i*pointerSize) : BitConverter.ToUInt32(buffer,8+i*pointerSize);
    if(id==0 || id>uint.MaxValue || !seen.Add(id)) {
     evidence.Processes.Clear(); evidence.Error="OWNED_JOB_PROCESS_LIST_PID_INVALID"; return evidence;
    }
    JobProcessEvidence process=new JobProcessEvidence(); process.ProcessId=id; evidence.Processes.Add(process);
   }
   evidence.CapturedProcessCount=evidence.Processes.Count; return evidence;
  }
  static void AddIdentityError(JobProcessEvidence process,string error) {
   process.Error=Bound(process.Error==null ? error : process.Error+";"+error);
  }
  static JobResidualEvidence CaptureResidualProcesses(IntPtr job,string reason) {
   byte[] buffer=new byte[8+64*IntPtr.Size]; uint returned;
   bool ok=QueryInformationJobObject(job,3,buffer,(uint)buffer.Length,out returned);
   int error=ok ? 0 : Marshal.GetLastWin32Error();
   JobResidualEvidence evidence=DecodeProcessIdList(buffer,IntPtr.Size,ok,error);
   evidence.Reason=reason; evidence.CapturedUtc=DateTime.UtcNow.ToString("o");
   foreach(JobProcessEvidence process in evidence.Processes) {
    // QUERY_LIMITED_INFORMATION only. A reused PID must pass membership against
    // this exact still-open job before either creation time or image is read.
    IntPtr handle=OpenProcess(0x1000,false,(uint)process.ProcessId);
    if(handle==IntPtr.Zero) {
     int openError=Marshal.GetLastWin32Error(); process.State=(openError==87 || openError==1168) ? "ExitedBeforeOpen" : "OpenFailed";
     AddIdentityError(process,"OpenOwnedProcess:"+openError); continue;
    }
    try {
     bool owned;
     if(!IsProcessInJob(handle,job,out owned)) { process.State="OwnershipQueryFailed"; AddIdentityError(process,"IsProcessInOwnedJob:"+Marshal.GetLastWin32Error()); continue; }
     process.IsInOwnedJob=owned;
     if(!owned) { process.State="NoLongerOwned"; continue; }
     long creation,exit,kernel,user;
     if(GetProcessTimes(handle,out creation,out exit,out kernel,out user)) process.CreationFileTime=creation;
     else AddIdentityError(process,"OwnedProcessCreationTime:"+Marshal.GetLastWin32Error());
     StringBuilder image=new StringBuilder(1024); uint length=1024;
     if(QueryFullProcessImageNameW(handle,0,image,ref length)) {
      if(length<1024 && image.Length==(int)length) process.ImagePath=image.ToString();
      else AddIdentityError(process,"OwnedProcessImageLengthInvalid");
     } else AddIdentityError(process,"OwnedProcessImage:"+Marshal.GetLastWin32Error());
     process.State=process.Error==null ? "OwnedIdentityCaptured" : "OwnedIdentityPartial";
    } catch(Exception e) { process.State="IdentityCaptureFailed"; AddIdentityError(process,Bound(e.Message)); }
    finally { if(!CloseHandle(handle)) AddIdentityError(process,"OwnedQueryHandleClose:"+Marshal.GetLastWin32Error()); }
   }
   return evidence;
  }
  static string Sha(System.IO.Stream stream) {
   using(System.Security.Cryptography.SHA256 sha=System.Security.Cryptography.SHA256.Create())
    return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
  }
  static void Watchdog(IntPtr held,long created,string image,IntPtr job) {
   uint state=WaitForSingleObject(held,0);
   if(state==0) throw new InvalidOperationException("CFA1_WATCHDOG_LOST");
   if(state!=258) throw new Win32Exception(Marshal.GetLastWin32Error(),"CFA1_WATCHDOG_WAIT_FAILED");
   long actual,exit,kernel,user; Check(GetProcessTimes(held,out actual,out exit,out kernel,out user),"CFA1_WATCHDOG_TIMES");
   StringBuilder path=new StringBuilder(32768); uint length=32768;
   Check(QueryFullProcessImageNameW(held,0,path,ref length),"CFA1_WATCHDOG_IMAGE");
   if(actual!=created || !String.Equals(path.ToString(),image,StringComparison.Ordinal)) throw new InvalidOperationException("CFA1_WATCHDOG_IDENTITY");
   bool inside; Check(IsProcessInJob(held,job,out inside),"CFA1_WATCHDOG_JOB_QUERY");
   if(inside) throw new InvalidOperationException("CFA1_WATCHDOG_INSIDE_CANDIDATE_JOB");
  }
  // New namespace and type: the frozen V4 source and original runner stay unchanged.
  public static JobResult Run(string cmd,string command,string directory,string stdout,string stderr,string environment,int timeoutMs,
   int watchdogPid,long watchdogCreated,string watchdogImage,string watchdogImageHash,string cancelPath,string operationPath,string operationHash) {
   JobResult r=new JobResult(); PI pi=new PI(); bool assigned=false,attributesReady=false;
   System.Diagnostics.Stopwatch clock=System.Diagnostics.Stopwatch.StartNew();
   IntPtr heldWatchdog=IntPtr.Zero; System.IO.FileStream imagePin=null,operationPin=null;
   IntPtr job=IntPtr.Zero,outFile=IntPtr.Zero,errFile=IntPtr.Zero,input=IntPtr.Zero,attrs=IntPtr.Zero,handles=IntPtr.Zero,env=IntPtr.Zero;
   try {
    if(timeoutMs!=180000 || watchdogPid<1 || watchdogCreated<1) throw new ArgumentException("CFA1_RUNNER_TYPED_ARGUMENTS");
    operationPin=new System.IO.FileStream(operationPath,System.IO.FileMode.Open,System.IO.FileAccess.Read,System.IO.FileShare.Read);
    if(!String.Equals(Sha(operationPin),operationHash,StringComparison.Ordinal)) throw new InvalidOperationException("CFA1_OPERATION_CHANGED");
    imagePin=new System.IO.FileStream(watchdogImage,System.IO.FileMode.Open,System.IO.FileAccess.Read,System.IO.FileShare.Read);
    if(!String.Equals(Sha(imagePin),watchdogImageHash,StringComparison.Ordinal)) throw new InvalidOperationException("CFA1_WATCHDOG_IMAGE_HASH");
    heldWatchdog=OpenProcess(0x101000,false,(uint)watchdogPid); Check(heldWatchdog!=IntPtr.Zero,"CFA1_OPEN_EXACT_WATCHDOG");
    r.WatchdogIdentityHeld=true;
    job=CreateJobObjectW(IntPtr.Zero,null); Check(job!=IntPtr.Zero,"CreateOwnedJob");
    EXT_LIMIT limit=new EXT_LIMIT(); limit.Basic.Flags=0x2000;
    Check(SetInformationJobObject(job,9,ref limit,(uint)Marshal.SizeOf(typeof(EXT_LIMIT))),"SetKillOnClose");
    outFile=File(stdout,0x40000000,1); errFile=File(stderr,0x40000000,1); input=File("NUL",0x80000000,3);
    IntPtr size=IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
    attrs=Marshal.AllocHGlobal(size); Check(InitializeProcThreadAttributeList(attrs,1,0,ref size),"InitializeHandleList"); attributesReady=true;
    handles=Marshal.AllocHGlobal(IntPtr.Size*3);
    Marshal.WriteIntPtr(handles,0,input); Marshal.WriteIntPtr(handles,IntPtr.Size,outFile); Marshal.WriteIntPtr(handles,IntPtr.Size*2,errFile);
    Check(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x20002),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero),"RestrictInheritedHandles");
    SIX startup=new SIX(); startup.Info.Size=Marshal.SizeOf(typeof(SIX)); startup.Info.Flags=0x100;
    startup.Info.Input=input; startup.Info.Output=outFile; startup.Info.Error=errFile; startup.Attributes=attrs;
    env=Marshal.StringToHGlobalUni(environment);
    // CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
    // | CREATE_SUSPENDED. Explicit capture handles remain in the restricted list.
    Check(CreateProcessW(cmd,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,true,0x08080404,env,directory,ref startup,out pi),"CreateSuspendedCompiler");
    r.Started=true; r.ProcessId=pi.ProcessId;
    long exit,kernel,user; Check(GetProcessTimes(pi.Process,out r.CreationFileTime,out exit,out kernel,out user),"OwnedProcessIdentity");
    Check(AssignProcessToJobObject(job,pi.Process),"AssignSuspendedCompilerToJob"); assigned=true;
    Watchdog(heldWatchdog,watchdogCreated,watchdogImage,job); r.WatchdogOutsideJobBeforeResume=true;
    if(System.IO.File.Exists(cancelPath)) {r.Cancelled=true;throw new InvalidOperationException("CFA1_CANCELLATION_OBSERVED");}
    Check(ResumeThread(pi.Thread)!=0xffffffff,"ResumeOwnedCompiler");
    while(true) {
     try { Watchdog(heldWatchdog,watchdogCreated,watchdogImage,job); }
     catch {r.WatchdogLost=true;throw;}
     // Any observation at the operation-bound fixed cancel path fails closed.
     // The coordinator validates the JSON identity; malformed cancellation can only stop this owned Job.
     if(System.IO.File.Exists(cancelPath)) {r.Cancelled=true;throw new InvalidOperationException("CFA1_CANCELLATION_OBSERVED");}
     int remaining=timeoutMs-(int)clock.ElapsedMilliseconds;
     if(remaining<=0) {r.TimedOut=true;throw new TimeoutException("CFA1_NATIVE_180000MS_TIMEOUT");}
     uint wait=WaitForSingleObject(pi.Process,(uint)Math.Min(50,remaining));
     if(wait==0) break;
     if(wait!=258) throw new Win32Exception(Marshal.GetLastWin32Error(),"WaitOwnedCompiler");
    }
    uint code; Check(GetExitCodeProcess(pi.Process,out code),"OwnedCompilerExit"); r.ExitCode=unchecked((int)code);
    for(int i=0;Active(job)!=0 && i<60;i++) {
     Watchdog(heldWatchdog,watchdogCreated,watchdogImage,job);
     if(System.IO.File.Exists(cancelPath)) {r.Cancelled=true;throw new InvalidOperationException("CFA1_CANCELLATION_OBSERVED");}
     if(clock.ElapsedMilliseconds>=timeoutMs) {r.TimedOut=true;throw new TimeoutException("CFA1_NATIVE_180000MS_TIMEOUT");}
     System.Threading.Thread.Sleep(50);
    }
    if(Active(job)!=0) throw new InvalidOperationException("CFA1_NATIVE_DESCENDANTS_REMAIN");
    r.ContainmentVerified=true;
    Watchdog(heldWatchdog,watchdogCreated,watchdogImage,job); r.WatchdogOutsideJobAfterEmpty=true;
   } catch(Exception e) {
    r.PrimaryError=Bound(e.Message);
    // Preserve failure first; diagnostic failures cannot skip exact-job cleanup
    // or replace the original timeout/drain error. Capture precedes termination.
    if(assigned) {
     try { r.ResidualProcesses=CaptureResidualProcesses(job,r.TimedOut ? "TimeoutBeforeTermination" : "FailureBeforeTermination"); }
     catch(Exception diagnosticError) {
      r.ResidualProcesses=new JobResidualEvidence(); r.ResidualProcesses.Reason="CaptureFailedBeforeTermination";
      r.ResidualProcesses.CapturedUtc=DateTime.UtcNow.ToString("o"); r.ResidualProcesses.Error=Bound(diagnosticError.Message);
     }
    }
   }
   finally {
    if(pi.Process!=IntPtr.Zero && !r.ContainmentVerified) {
     try {
      if(assigned) { Check(TerminateJobObject(job,124),"TerminateOwnedCompilerTree"); r.ContainmentVerified=Drain(job); }
      else { Check(TerminateProcess(pi.Process,124),"TerminateUnresumedCompiler"); r.ContainmentVerified=WaitForSingleObject(pi.Process,3000)==0; }
      if(!r.ContainmentVerified) r.CleanupErrors.Add("OWNED_COMPILER_TREE_EXIT_UNVERIFIED");
     } catch(Exception e) { r.CleanupErrors.Add(Bound(e.Message)); }
    }
    if(r.ContainmentVerified && !r.WatchdogOutsideJobAfterEmpty && heldWatchdog!=IntPtr.Zero && job!=IntPtr.Zero) {
     try {Watchdog(heldWatchdog,watchdogCreated,watchdogImage,job);r.WatchdogOutsideJobAfterEmpty=true;}
     catch(Exception e) {r.CleanupErrors.Add("CFA1_POST_EMPTY_WATCHDOG:"+Bound(e.Message));}
    }
    r.FinishedFileTime=DateTime.UtcNow.ToFileTimeUtc();
    // Closing this job kills only its assigned compiler descendants.
    foreach(IntPtr h in new IntPtr[]{pi.Thread,pi.Process,job,input,outFile,errFile,heldWatchdog}) {
     if(h!=IntPtr.Zero && !CloseHandle(h)) r.CleanupErrors.Add("OWNED_HANDLE_CLOSE_FAILED:"+Marshal.GetLastWin32Error());
    }
    if(attributesReady) DeleteProcThreadAttributeList(attrs);
    if(attrs!=IntPtr.Zero) Marshal.FreeHGlobal(attrs);
    if(handles!=IntPtr.Zero) Marshal.FreeHGlobal(handles);
    if(env!=IntPtr.Zero) Marshal.FreeHGlobal(env);
    if(imagePin!=null) {try{imagePin.Dispose();}catch(Exception e){r.CleanupErrors.Add("CFA1_IMAGE_PIN:"+Bound(e.Message));}}
    if(operationPin!=null) {try{operationPin.Dispose();}catch(Exception e){r.CleanupErrors.Add("CFA1_OPERATION_PIN:"+Bound(e.Message));}}
   }
   return r;
  }
 }
}
'@ -ErrorAction Stop | Out-Null
}

function Invoke-CFA1NativeRunner {
    param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs,$Context)
    if($BudgetMs -ne 180000 -or $Cmd -cne (Join-Path $env:SystemRoot 'System32\cmd.exe')){throw 'CFA1_FIXED_NATIVE_RUN'}
    $expectedRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-V4-Execution-'+$Context.Nonce)
    if($Plan.CmdPath -cne (Join-Path $expectedRoot 'execute.cmd') -or
        $Plan.StdoutPath -cne (Join-Path $expectedRoot 'candidate.stdout.txt') -or
        $Plan.StderrPath -cne (Join-Path $expectedRoot 'candidate.stderr.txt')){throw 'CFA1_NATIVE_PLAN_BINDING'}
    $exe=Join-Path $env:LOCALAPPDATA 'CNG-A750P0-Diagnostic-V4-Build-769cc1466dc44723b3f12b690139240e\build\CNG-A750P0-Diagnostic-V4.exe'
    $confirmation=Join-Path $expectedRoot 'confirmation.txt'
    $expected=@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('"{0}" --lab-apply <"{1}"' -f $exe,$confirmation),'exit /b %ERRORLEVEL%')
    if([IO.File]::ReadAllText($Plan.CmdPath) -cne (($expected -join "`r`n")+"`r`n") -or
        [IO.File]::ReadAllText($confirmation) -cne "A750 P0 DIAGNOSTIC V4 - ISOLATED VM ONLY`r`n"){throw 'CFA1_FROZEN_COMMAND_BINDING'}
    # The caller compiled this before arming; a missing type cannot initialize late.
    if($null -eq ('Cng.ConnectionFailureAuditV1.NativeJob' -as [type])){throw 'CFA1_RUNNER_NOT_PREFLIGHTED'}
    $identity=$Context.WatchdogIdentity
    $arguments='"'+$Cmd+'" /D /C ""'+$Plan.CmdPath+'""'
    return [Cng.ConnectionFailureAuditV1.NativeJob]::Run($Cmd,$arguments,$expectedRoot,
        $Plan.StdoutPath,$Plan.StderrPath,$EnvironmentBlock,180000,
        [int]$identity.Pid,[long]$identity.CreatedFileTime,[string]$identity.ImagePath,[string]$Context.WatchdogImageSha256,
        (Join-Path $Context.StageRoot 'cancel.request.json'),(Join-Path $Context.StageRoot 'watchdog-operation.json'),[string]$Context.OperationSha256)
}
