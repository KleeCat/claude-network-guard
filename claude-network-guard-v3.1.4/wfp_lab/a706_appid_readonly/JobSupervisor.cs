// Owns one unnamed process job; no WFP or network API, no system-wide objects.
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Text;

namespace CngA706Runtime {
 public sealed class JobMember {
  public int Pid;
  public string Image,StartedUtc,ReadError;
 }
 public sealed class RunResult {
  public bool Success, JobAssigned, ExactJobMembership, JobClosed, ParentExited, ActiveProcessesZero, ForcedTermination;
  public int Pid, ExitCode;
  public uint TotalProcesses, ActiveProcesses;
  public string StartedUtc, FinishedUtc, Stdout, Stderr, Error;
  public JobMember[] JobAtGo;
 }
 public static class JobSupervisor {
  [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
   public long PerProcessUserTimeLimit,PerJobUserTimeLimit;
   public uint LimitFlags;
   public UIntPtr MinimumWorkingSetSize,MaximumWorkingSetSize;
   public uint ActiveProcessLimit;
   public UIntPtr Affinity;
   public uint PriorityClass,SchedulingClass;
  }
  [StructLayout(LayoutKind.Sequential)] struct IoCounters {
   public ulong ReadOperationCount,WriteOperationCount,OtherOperationCount,ReadTransferCount,WriteTransferCount,OtherTransferCount;
  }
  [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {
   public BasicLimits BasicLimitInformation;
   public IoCounters IoInfo;
   public UIntPtr ProcessMemoryLimit,JobMemoryLimit,PeakProcessMemoryUsed,PeakJobMemoryUsed;
  }
  [StructLayout(LayoutKind.Sequential)] struct Accounting {
   public long TotalUserTime,TotalKernelTime,ThisPeriodTotalUserTime,ThisPeriodTotalKernelTime;
   public uint TotalPageFaultCount,TotalProcesses,ActiveProcesses,TotalTerminatedProcesses;
  }
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
  static extern IntPtr CreateJobObjectW(IntPtr attributes,string name);
  [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimits information,uint length);
  [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting information,uint length,IntPtr returned);
  [DllImport("kernel32.dll",EntryPoint="QueryInformationJobObject",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool QueryJobProcessIds(IntPtr job,int kind,IntPtr information,uint length,IntPtr returned);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder image,ref uint length);
  [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
  [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool IsProcessInJob(IntPtr process,IntPtr job,[MarshalAs(UnmanagedType.Bool)] out bool member);
  [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool TerminateJobObject(IntPtr job,uint code);
  [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool CloseHandle(IntPtr handle);

  static void Require(bool value,string text) {
   if(!value) throw new InvalidOperationException(text+":"+Marshal.GetLastWin32Error());
  }
  static Accounting ReadAccounting(IntPtr job) {
   Accounting value;
   Require(QueryInformationJobObject(job,1,out value,(uint)Marshal.SizeOf(typeof(Accounting)),IntPtr.Zero),"JOB_QUERY");
   return value;
  }
  static JobMember[] ReadMembers(IntPtr job,Process ownedProcess,string expectedImage) {
   const int bytes=8+256*8;
   IntPtr buffer=Marshal.AllocHGlobal(bytes);
   try {
    Require(QueryJobProcessIds(job,3,buffer,bytes,IntPtr.Zero),"JOB_PROCESS_IDS");
    int assigned=Marshal.ReadInt32(buffer,0),count=Marshal.ReadInt32(buffer,4);
    Require(assigned==count && count==1,"JOB_INITIAL_PROCESS_COUNT");
    List<JobMember> result=new List<JobMember>();
    for(int i=0;i<count;i++) {
     JobMember item=new JobMember();item.Pid=checked((int)Marshal.ReadInt64(buffer,8+i*8));
     Require(item.Pid==ownedProcess.Id,"JOB_INITIAL_PROCESS_PID");
     uint length=32768;StringBuilder image=new StringBuilder((int)length);
     Require(QueryFullProcessImageNameW(ownedProcess.Handle,0,image,ref length),"OWNED_PROCESS_IMAGE");
     item.Image=image.ToString();
     Require(String.Equals(item.Image,expectedImage,StringComparison.OrdinalIgnoreCase),"OWNED_PROCESS_IMAGE_PATH");
     item.StartedUtc=ownedProcess.StartTime.ToUniversalTime().ToString("o");
     result.Add(item);
    }
    return result.ToArray();
   } finally { Marshal.FreeHGlobal(buffer); }
  }
  static string Quote(string arg) {
   if(arg.IndexOf('"')>=0 || arg.IndexOf('\r')>=0 || arg.IndexOf('\n')>=0 || arg.EndsWith("\\"))
    throw new InvalidOperationException("ARGUMENT_REFUSED");
   return "\""+arg+"\"";
  }
  public static RunResult Run(string image,string[] arguments,string nonce,int timeoutMs) {
   if(IntPtr.Size!=8 || Marshal.SizeOf(typeof(ExtendedLimits))!=144 || Marshal.SizeOf(typeof(Accounting))!=48)
    throw new InvalidOperationException("X64_JOB_ABI_REQUIRED");
   if(timeoutMs<1000 || timeoutMs>15000) throw new InvalidOperationException("TIMEOUT_BOUND");
   RunResult result=new RunResult();
   result.StartedUtc=DateTime.UtcNow.ToString("o");
   result.Stdout=""; result.Stderr=""; result.Error=null; result.ExitCode=-1;
   IntPtr job=IntPtr.Zero;
   Process process=null;
   Task<string> stdout=null,stderr=null;
   try {
    job=CreateJobObjectW(IntPtr.Zero,null); Require(job!=IntPtr.Zero,"JOB_CREATE");
    ExtendedLimits limits=new ExtendedLimits(); limits.BasicLimitInformation.LimitFlags=0x2000;
    Require(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(ExtendedLimits))),"JOB_KILL_ON_CLOSE");
    ProcessStartInfo info=new ProcessStartInfo();
    info.FileName=image; info.Arguments=String.Join(" ",Array.ConvertAll(arguments,Quote));
    info.UseShellExecute=false; info.CreateNoWindow=true;
    info.RedirectStandardInput=true; info.RedirectStandardOutput=true; info.RedirectStandardError=true;
    process=new Process(); process.StartInfo=info;
    Require(process.Start(),"PROCESS_START"); result.Pid=process.Id;
    stdout=process.StandardOutput.ReadToEndAsync(); stderr=process.StandardError.ReadToEndAsync();
    // The reviewed helper is blocked on stdin before any AppID query or child.
    Require(AssignProcessToJobObject(job,process.Handle),"JOB_ASSIGN"); result.JobAssigned=true;
    bool member; Require(IsProcessInJob(process.Handle,job,out member) && member,"EXACT_JOB_MEMBERSHIP");
    result.ExactJobMembership=true;
    result.JobAtGo=ReadMembers(job,process,image);
    process.StandardInput.WriteLine("GO "+nonce); process.StandardInput.Flush(); process.StandardInput.Close();
    Require(process.WaitForExit(timeoutMs),"PROCESS_TIMEOUT");
    result.ParentExited=true; result.ExitCode=process.ExitCode;
    Require(Task.WaitAll(new Task[]{stdout,stderr},2000),"OUTPUT_TIMEOUT");
    result.Stdout=stdout.Result; result.Stderr=stderr.Result;
    Require(result.Stdout.Length<=131072 && result.Stderr.Length<=4096,"OUTPUT_BOUND");
    result.Success=result.ExitCode==0 && result.Stderr.Length==0;
   } catch(Exception exception) {
    result.Success=false; result.Error=exception.GetType().Name+":"+exception.Message;
   } finally {
    if(process!=null) {
     try {
      if(!process.HasExited) {
       result.ForcedTermination=true; result.Success=false;
       if(result.JobAssigned) Require(TerminateJobObject(job,90),"OWNED_JOB_TERMINATE");
       else process.Kill();
       Require(process.WaitForExit(2000),"PARENT_TERMINATION_WAIT");
      }
      result.ParentExited=process.HasExited;
      if(result.ParentExited) result.ExitCode=process.ExitCode;
      if(stdout!=null && stderr!=null && Task.WaitAll(new Task[]{stdout,stderr},2000)) {
       result.Stdout=stdout.Result; result.Stderr=stderr.Result;
      }
     } catch(Exception exception) { result.Success=false; result.Error=(result.Error??"")+";cleanup:"+exception.Message; }
     finally { process.Dispose(); }
    }
    if(job!=IntPtr.Zero) {
     try {
      Accounting final=ReadAccounting(job);
      Stopwatch normalExit=Stopwatch.StartNew();
      while(final.ActiveProcesses!=0 && normalExit.ElapsedMilliseconds<2000) {
       Thread.Sleep(10); final=ReadAccounting(job);
      }
      if(final.ActiveProcesses!=0) {
       result.ForcedTermination=true; result.Success=false;
       Require(TerminateJobObject(job,91),"REMAINING_OWNED_JOB_TERMINATE");
       Stopwatch deadline=Stopwatch.StartNew();
       do { Thread.Sleep(10); final=ReadAccounting(job); } while(final.ActiveProcesses!=0 && deadline.ElapsedMilliseconds<2000);
      }
      result.TotalProcesses=final.TotalProcesses; result.ActiveProcesses=final.ActiveProcesses;
      result.ActiveProcessesZero=final.ActiveProcesses==0;
      Require(result.ActiveProcessesZero,"JOB_NOT_EMPTY");
     } catch(Exception exception) { result.Success=false; result.Error=(result.Error??"")+";jobcleanup:"+exception.Message; }
     result.JobClosed=CloseHandle(job);
     if(!result.JobClosed) { result.Success=false; result.Error=(result.Error??"")+";job-close-failed"; }
    }
    result.FinishedUtc=DateTime.UtcNow.ToString("o");
   }
   return result;
  }
 }
}
