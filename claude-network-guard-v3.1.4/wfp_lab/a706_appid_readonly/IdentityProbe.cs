// Read-only application identity probe. No WFP engine, writer or network API.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace CngA706 {
 public static class IdentityProbe {
  const string VersionMarker = "__VERSION__";
  const int MaximumBlobBytes = 8192;
  [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
  [DllImport("Fwpuclnt.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
  static extern uint FwpmGetAppIdFromFileName0([MarshalAs(UnmanagedType.LPWStr)] string path, out IntPtr memory);
  [DllImport("Fwpuclnt.dll", ExactSpelling=true)]
  static extern void FwpmFreeMemory0(ref IntPtr memory);
  [DllImport("kernel32.dll",SetLastError=true)]
  [return:MarshalAs(UnmanagedType.Bool)]
  static extern bool IsProcessInJob(IntPtr process,IntPtr job,[MarshalAs(UnmanagedType.Bool)] out bool member);

  static void Require(bool value, string message) {
   if (!value) throw new InvalidOperationException(message);
  }
  static string Hash(byte[] bytes) {
   using (SHA256 sha=SHA256.Create()) return Hex(sha.ComputeHash(bytes));
  }
  static string HashFile(string path) {
   using (FileStream stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
   using (SHA256 sha=SHA256.Create()) return Hex(sha.ComputeHash(stream));
  }
  static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant(); }
  static string Json(string value) {
   StringBuilder text=new StringBuilder("\"");
   foreach(char ch in value) {
    if(ch=='\"') text.Append("\\\"");
    else if(ch=='\\') text.Append("\\\\");
    else if(ch<32 || ch>126) text.Append("\\u"+((int)ch).ToString("x4"));
    else text.Append(ch);
   }
   return text.Append('"').ToString();
  }
  static void Emit(string content) { Console.WriteLine(content); Console.Out.Flush(); }
  static string OwnImage() {
   string actual=Process.GetCurrentProcess().MainModule.FileName;
   Require(String.Equals(actual,Assembly.GetExecutingAssembly().Location,StringComparison.OrdinalIgnoreCase),"IMAGE_LOCATION_MISMATCH");
   return actual;
  }
  static void GuardRoot(string nonce,string root) {
   Require(Regex.IsMatch(nonce,"^[0-9a-f]{32}$"),"NONCE");
   string exact=@"C:\CDKTemp\CNG-A706-ReadOnly-"+nonce;
   Require(String.Equals(Path.GetFullPath(root),exact,StringComparison.Ordinal),"EXACT_RUNTIME_ROOT");
   Require(Directory.Exists(root),"RUNTIME_ROOT_MISSING");
   GuardAncestors(root);
  }
  static void GuardAncestors(string path) {
   for(string cursor=path; !String.IsNullOrEmpty(cursor); cursor=Path.GetDirectoryName(cursor)) {
    Require((File.GetAttributes(cursor)&FileAttributes.ReparsePoint)==0,"REPARSE_POINT_REFUSED");
   }
  }
  static void GuardImage(string root,string path) {
   string a=Path.Combine(root,@"runtime\A\probe.exe");
   string b=Path.Combine(root,@"runtime\B\probe.exe");
   Require(path==Path.GetFullPath(path) && (String.Equals(path,a,StringComparison.OrdinalIgnoreCase)||String.Equals(path,b,StringComparison.OrdinalIgnoreCase)),"EXACT_FIXTURE_IMAGE");
   Require(File.Exists(path),"FIXTURE_IMAGE_MISSING");
   GuardAncestors(path);
  }
  static void Query(string nonce,string root,string path,string kind) {
   GuardImage(root,path);
   string actual=OwnImage();
   GuardImage(root,actual);
   IntPtr memory=IntPtr.Zero;
   using(FileStream pin=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
    Require(pin.Length>0 && pin.Length<=1048576,"FIXTURE_IMAGE_SIZE");
    byte[] file=new byte[pin.Length];
    int offset=0;
    while(offset<file.Length) {
     int count=pin.Read(file,offset,file.Length-offset);
     Require(count>0,"SHORT_IMAGE_READ"); offset+=count;
    }
    string imageHash=Hash(file);
    try {
     uint status=FwpmGetAppIdFromFileName0(path,out memory);
     Require(status==0,"APPID_API_STATUS_"+status);
     Require(memory!=IntPtr.Zero,"APPID_NULL_MEMORY");
     Blob blob=(Blob)Marshal.PtrToStructure(memory,typeof(Blob));
     Require(blob.Size>=2 && blob.Size<=MaximumBlobBytes && (blob.Size&1)==0 && blob.Data!=IntPtr.Zero,"APPID_BLOB_BOUND");
     byte[] bytes=new byte[blob.Size];
     Marshal.Copy(blob.Data,bytes,0,bytes.Length);
     Require(bytes[bytes.Length-1]==0 && bytes[bytes.Length-2]==0,"APPID_UNTERMINATED_UTF16");
     string decoded=new UnicodeEncoding(false,false,true).GetString(bytes,0,bytes.Length-2);
     Require(decoded.IndexOf('\0')<0,"APPID_EMBEDDED_NUL");
     Require(pin.Length==file.Length && HashFile(path)==imageHash,"IMAGE_CHANGED_DURING_QUERY");
     Emit("{\"schema\":\"CNG_A706_APPID_ROW_V1\",\"kind\":"+Json(kind)+",\"nonce\":"+Json(nonce)+
      ",\"version\":"+Json(VersionMarker)+",\"pid\":"+Process.GetCurrentProcess().Id+
      ",\"utc\":"+Json(DateTime.UtcNow.ToString("o"))+",\"image\":"+Json(actual)+",\"image_sha256\":"+Json(HashFile(actual))+
      ",\"query_path\":"+Json(path)+",\"query_file_bytes\":"+file.Length+",\"query_file_sha256\":"+Json(imageHash)+
      ",\"api_status\":"+status+",\"appid_bytes\":"+blob.Size+",\"appid_hex\":"+Json(Hex(bytes))+
      ",\"appid_sha256\":"+Json(Hash(bytes))+",\"appid_utf16\":"+Json(decoded)+"}");
    } finally { if(memory!=IntPtr.Zero) FwpmFreeMemory0(ref memory); }
   }
  }
  static int Child(string nonce,string root,string path) {
   GuardImage(root,path);
   Query(nonce,root,OwnImage(),"PARENT_SELF");
   ProcessStartInfo info=new ProcessStartInfo(path,"--self "+nonce+" \""+root+"\"");
   info.UseShellExecute=false; info.CreateNoWindow=true;
   info.RedirectStandardInput=true; info.RedirectStandardOutput=true; info.RedirectStandardError=true;
   using(Process child=new Process()) {
    child.StartInfo=info;
    Require(child.Start(),"CHILD_START");
    Emit("{\"schema\":\"CNG_A706_CHILD_START_V1\",\"nonce\":"+Json(nonce)+",\"parent_pid\":"+Process.GetCurrentProcess().Id+
     ",\"child_pid\":"+child.Id+",\"child_path\":"+Json(path)+",\"child_started_utc\":"+Json(child.StartTime.ToUniversalTime().ToString("o"))+"}");
    Task<string> stdout=child.StandardOutput.ReadToEndAsync();
    Task<string> stderr=child.StandardError.ReadToEndAsync();
    try {
     bool inJob;
     Require(IsProcessInJob(child.Handle,IntPtr.Zero,out inJob) && inJob,"CHILD_JOB_MEMBERSHIP");
     child.StandardInput.WriteLine("GO "+nonce); child.StandardInput.Flush(); child.StandardInput.Close();
     Require(child.WaitForExit(5000),"CHILD_TIMEOUT");
     Require(Task.WaitAll(new Task[]{stdout,stderr},2000),"CHILD_STREAM_TIMEOUT");
     Require(stdout.Result.Length<=65536 && stderr.Result.Length<=4096,"CHILD_OUTPUT_BOUND");
     Emit("{\"schema\":\"CNG_A706_CHILD_RESULT_V1\",\"nonce\":"+Json(nonce)+",\"parent_pid\":"+Process.GetCurrentProcess().Id+
      ",\"child_pid\":"+child.Id+",\"exit\":"+child.ExitCode+",\"stdout_base64\":"+Json(Convert.ToBase64String(Encoding.UTF8.GetBytes(stdout.Result)))+
      ",\"stderr_base64\":"+Json(Convert.ToBase64String(Encoding.UTF8.GetBytes(stderr.Result)))+"}");
     return child.ExitCode;
    } finally { if(!child.HasExited) { child.Kill(); Require(child.WaitForExit(2000),"CHILD_KILL_INCOMPLETE"); } }
   }
  }
  public static int Main(string[] args) {
   try {
    Require(args.Length==3 || args.Length==4,"ARGUMENT_COUNT");
    string mode=args[0],nonce=args[1],root=args[2];
    Require(Regex.IsMatch(nonce,"^[0-9a-f]{32}$"),"NONCE");
    Require(Console.ReadLine()=="GO "+nonce,"SUPERVISOR_HANDSHAKE");
    bool inJob;
    Require(IsProcessInJob(Process.GetCurrentProcess().Handle,IntPtr.Zero,out inJob) && inJob,"SUPERVISOR_JOB_REQUIRED");
    GuardRoot(nonce,root);
    GuardImage(root,OwnImage());
    if(mode=="--self" && args.Length==3) { Query(nonce,root,OwnImage(),"SELF"); return 0; }
    if(mode=="--query" && args.Length==4) { Query(nonce,root,args[3],"QUERY"); return 0; }
    if(mode=="--child" && args.Length==4) return Child(nonce,root,args[3]);
    throw new InvalidOperationException("MODE_REFUSED");
   } catch(Exception exception) { Console.Error.WriteLine(exception.GetType().Name+":"+exception.Message); return 2; }
  }
 }
}
