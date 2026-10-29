# A.7.50L - separately compiled non-target synthetic probe; Guest-only loopback L1.
# PREPARED ONLY: not tested in the new Guest yet. User approved this L1 scope.
# No WFP filter creation, --lab-apply, real Claude/Clash or external NIC.
# Non-target AppID separation is by new distinct on-disk exe path; this script
# never installs filters or claims active WFP non-target protection.
# Host must pin VM UUID, zero NICs, sole clean checkpoint, and original VM Off
# immediately BEFORE and AFTER running this script in the disposable Guest.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ($cs.Manufacturer -cne 'Microsoft Corporation' -or
    $cs.Model -cne 'Virtual Machine' -or
    $env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or
    [string]$os.BuildNumber -ne '26300' -or
    @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
    throw 'A750L_ABORT_GUEST_IDENTITY_OR_NETWORK'
}
# HOST stages precisely two pinned repository files in this fresh Guest directory.
$dir=Split-Path -Parent $MyInvocation.MyCommand.Path
$cpp=Join-Path $dir 'A750L-NonTargetLoopbackProbe.cpp'
$probe=Join-Path $dir 'CNG-NonTargetProbe.exe'
$obj=Join-Path $dir 'CNG-NonTargetProbe.obj'
$cmd=Join-Path $dir 'build-nontarget.cmd'
$importsLog=Join-Path $dir 'imports.txt'
$origProbe=Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
$origSha='9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF'
$srcSha='2E3E0842C01458AA22C24E230CE238CA5ABA75497F1286419EC897D0ABF31D76'
$dev='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat'
$allStage=@(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop)
if($allStage.Count -ne 2 -or
   -not (Test-Path -LiteralPath $cpp -PathType Leaf) -or
   -not (Test-Path -LiteralPath $origProbe -PathType Leaf) -or
   -not (Test-Path -LiteralPath $dev -PathType Leaf) -or
   (Get-FileHash -LiteralPath $cpp -Algorithm SHA256 -ErrorAction Stop).Hash -cne $srcSha -or
   (Get-FileHash -LiteralPath $origProbe -Algorithm SHA256 -ErrorAction Stop).Hash -cne $origSha -or
   @(Get-Process -Name 'CNG-NonTargetProbe' -ErrorAction SilentlyContinue).Count -ne 0) {
   throw 'A750L_ABORT_PINNED_NON_TARGET_INPUTS'
}
$tcpBound=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
   Where-Object {$_.LocalPort -eq 7898 -or $_.LocalPort -eq 7899})
$udpBound=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
   Where-Object {$_.LocalPort -eq 7898})
if(($tcpBound.Count + $udpBound.Count) -ne 0) {
   throw 'A750L_ABORT_TEST_PORT_BUSY'
}
Write-Host 'A750L_GUEST_NONTARGET_PREFLIGHT_PASSED=True'
$cmds=@(
   '@echo off',
   'setlocal',
   'set "CL="',
   'set "_CL_="',
   ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $dev),
   'if errorlevel 1 exit /b 70',
   ('cl /nologo /EHsc /std:c++17 /W4 /utf-8 /Fe:"{0}" /Fo:"{1}" "{2}"' -f $probe,$obj,$cpp),
   'if errorlevel 1 exit /b 71',
   ('dumpbin /imports "{0}" > "{1}"' -f $probe,$importsLog),
   'if errorlevel 1 exit /b 72',
   'exit /b 0'
)
[IO.File]::WriteAllLines($cmd,[string[]]$cmds,[Text.Encoding]::ASCII)
Write-Host 'A750L_NONTARGET_COMPILATION_STARTED=True'
# Capture native compiler stdout locally to prevent extra remoting success objects.
$compilerOutput=@(& $env:ComSpec /D /C $cmd)
$compilerExit=$LASTEXITCODE
Write-Host ('A750L_COMPILER_EXIT_CODE='+$compilerExit)
if($compilerExit -ne 0 -or
   -not (Test-Path -LiteralPath $probe -PathType Leaf) -or
   -not (Test-Path -LiteralPath $obj -PathType Leaf) -or
   -not (Test-Path -LiteralPath $importsLog -PathType Leaf)) {
   $compilerOutput | Select-Object -Last 10 | ForEach-Object {Write-Host ('A750L_COMPILER_DIAG='+[string]$_)}
   throw 'A750L_ABORT_NATIVE_BUILD_NO_RETRY'
}
$imports=[IO.File]::ReadAllText($importsLog)
if($imports -match '(?i)Fwpuclnt[.]dll|\bFwpm[A-Za-z0-9_]+\b') {
   throw 'A750L_ABORT_NON_TARGET_UNEXPECTED_WFP_IMPORT'
}
$exeSha=(Get-FileHash -LiteralPath $probe -Algorithm SHA256 -ErrorAction Stop).Hash
if($exeSha -ceq $origSha -or
   [string]::Equals($probe,$origProbe,[StringComparison]::OrdinalIgnoreCase)) {
   throw 'A750L_ABORT_NOT_DISTINCT_NON_TARGET_IDENTITY'
}
$help=@(& $probe --help)
if($LASTEXITCODE -ne 0 -or
   -not (($help -join [Environment]::NewLine) -match 'CNG-NonTargetProbe.exe')) {
   throw 'A750L_ABORT_INDEPENDENT_HELP'
}
Write-Host 'A750L_DISTINCT_SOURCE_AND_EXE_PATHS_VERIFIED=True'
Write-Host 'A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True'
Write-Host ('A750L_NON_TARGET_SOURCE_SHA256='+$srcSha)
Write-Host ('A750L_NON_TARGET_EXE_SHA256='+$exeSha)
Write-Host ('A750L_NON_TARGET_EXE_BYTES='+(Get-Item -LiteralPath $probe).Length)


# Five listeners, no host network or any non-loopback address. All are
# owned by the invoking disposable Guest process and closed in finally.
$code = @'
using System;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Threading;

public sealed class CngA750LLoopbackServer {
    volatile bool running;
    readonly List<Socket> sockets = new List<Socket>();
    readonly List<Thread> threads = new List<Thread>();
    readonly List<string> errors = new List<string>();
    readonly object sync = new object();
    static readonly byte[] ping = Encoding.ASCII.GetBytes("CNG_LAB_PING_001");
    static readonly byte[] ack = Encoding.ASCII.GetBytes("CNG_LAB_ACK_001");

    Socket Bind(IPAddress addr, int port, bool tcp) {
        Socket s = new Socket(addr.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                              tcp ? ProtocolType.Tcp : ProtocolType.Udp);
        try {
            if(addr.AddressFamily == AddressFamily.InterNetworkV6)
                s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
            s.Bind(new IPEndPoint(addr, port));
            if(tcp) s.Listen(8);
            return s;
        } catch { s.Close(); throw; }
    }
    void Worker(object input) {
        var pair = (Tuple<Socket, bool>)input;
        Socket s = pair.Item1;
        bool tcp = pair.Item2;
        while(running) {
            try {
                if(!s.Poll(100000, SelectMode.SelectRead)) continue;
                if(tcp) {
                    Socket child = s.Accept();
                    child.Close();
                } else {
                    EndPoint remote = s.AddressFamily == AddressFamily.InterNetwork
                        ? (EndPoint)new IPEndPoint(IPAddress.Any, 0)
                        : (EndPoint)new IPEndPoint(IPAddress.IPv6Any, 0);
                    byte[] buf = new byte[128];
                    int got = s.ReceiveFrom(buf, ref remote);
                    if(got != ping.Length) continue;
                    bool good = true;
                    for(int i=0;i<got;i++) if(buf[i] != ping[i]) good = false;
                    if(good) s.SendTo(ack, remote);
                }
            } catch(ObjectDisposedException) { break; }
              catch(SocketException ex) {
                if(!running) break;
                lock(sync) errors.Add("SocketError=" + ex.SocketErrorCode.ToString());
                break;
              }
        }
    }
    void Launch(Socket socket, bool tcp) {
        sockets.Add(socket);
        Thread t = new Thread(new ParameterizedThreadStart(Worker));
        t.IsBackground = true;
        threads.Add(t);
        t.Start(Tuple.Create(socket, tcp));
    }
    public void Start() {
        if(running || sockets.Count != 0) throw new InvalidOperationException("already used");
        try {
            Socket a = Bind(IPAddress.Loopback, 7898, true); sockets.Add(a);
            Socket b = Bind(IPAddress.Loopback, 7899, true); sockets.Add(b);
            Socket c = Bind(IPAddress.Loopback, 7898, false); sockets.Add(c);
            Socket d = Bind(IPAddress.IPv6Loopback, 7898, true); sockets.Add(d);
            Socket e = Bind(IPAddress.IPv6Loopback, 7898, false); sockets.Add(e);
            running = true;
            foreach(Socket socket in sockets) {
                bool tcp = socket.SocketType == SocketType.Stream;
                Thread t = new Thread(new ParameterizedThreadStart(Worker));
                t.IsBackground = true;
                threads.Add(t);
                t.Start(Tuple.Create(socket, tcp));
            }
        } catch {
            running = false;
            foreach(Socket s in sockets) try { s.Close(); } catch { }
            sockets.Clear();
            throw;
        }
    }
    public bool Stop() {
        running = false;
        foreach(Socket s in sockets) try { s.Close(); } catch { }
        foreach(Thread t in threads) try { t.Join(1000); } catch { }
        bool stopped = true;
        foreach(Thread t in threads) if(t.IsAlive) stopped = false;
        sockets.Clear();
        threads.Clear();
        return stopped;
    }
    public string[] Errors {
        get { lock(sync) return errors.ToArray(); }
    }
}
'@
Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop

# Runs only the exact hash-pinned test Probe with fixed, literal loopback
# addresses; bounded per-case wait. Timeout kills only the child we started.
function Invoke-A750LProbe([string]$arguments, [string]$name) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $probe
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi
    $started = $false
    try {
        $started = $process.Start()
        if (-not $started) { throw 'A750L_ABORT_PROBE_START' }
        if (-not $process.WaitForExit(7000)) {
            try { $process.Kill() } catch {}
            try { [void]$process.WaitForExit(2000) } catch {}
            throw ('A750L_ABORT_PROBE_TIMEOUT_' + $name)
        }
        $stdout = $process.StandardOutput.ReadToEnd()
        $stderr = $process.StandardError.ReadToEnd()
        [pscustomobject]@{
            Name = $name
            ExitCode = $process.ExitCode
            SuccessMarker = ($stdout -match 'CNG_NON_TARGET_RESULT=SUCCESS' -and $stdout -match 'CNG_NON_TARGET_PROGRAM=V1')
            Output = $stdout.Trim()
            StdErr = $stderr.Trim()
        }
    } finally {
        if ($started) {
            try { if (-not $process.HasExited) { $process.Kill() } } catch {}
        }
        $process.Dispose()
    }
}

$tests = @(
    [pscustomobject]@{Name='TCP4-7898';Args='--tcp 127.0.0.1 7898'},
    [pscustomobject]@{Name='TCP4-7899';Args='--tcp 127.0.0.1 7899'},
    [pscustomobject]@{Name='UDP4-7898';Args='--udp 127.0.0.1 7898'},
    [pscustomobject]@{Name='TCP6-7898';Args='--tcp ::1 7898'},
    [pscustomobject]@{Name='UDP6-7898';Args='--udp ::1 7898'}
)
$server = New-Object CngA750LLoopbackServer
$all = @()
$timer = [Diagnostics.Stopwatch]::StartNew()
$stopped = $false
try {
    if (@(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
        throw 'A750L_ABORT_NETWORK_BEFORE_LISTENERS'
    }
    $server.Start()
    Write-Host 'A750L_NONTARGET_LOOPBACK_SERVER_READY=True'
    foreach ($case in $tests) {
        if ($timer.Elapsed.TotalSeconds -ge 50) { throw 'A750L_ABORT_OVERALL_DEADLINE' }
        if (@(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
            throw 'A750L_ABORT_NETWORK_CHANGED'
        }
        $result = Invoke-A750LProbe -arguments $case.Args -name $case.Name
        $all += $result
        Write-Host ('A750L_CASE=' + $result.Name + ';EXIT=' + $result.ExitCode + ';SUCCESS=' + $result.SuccessMarker)
        if ($result.ExitCode -ne 0 -or -not $result.SuccessMarker) {
            Write-Host ('A750L_FAILED_CASE_STDOUT=' + $result.Output)
            Write-Host ('A750L_FAILED_CASE_STDERR=' + $result.StdErr)
            throw ('A750L_ABORT_CASE_FAILED_' + $result.Name)
        }
    }
}
finally {
    # Even a failed case emits cleanup evidence, not only the success path.
    $stopped = $server.Stop()
    Write-Host ('A750L_TEST_SERVER_STOPPED=' + $stopped)
    $tcpLeft = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {
        $_.LocalPort -eq 7898 -or $_.LocalPort -eq 7899
    })
    $udpLeft = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {
        $_.LocalPort -eq 7898
    })
    $boundCount = $tcpLeft.Count + $udpLeft.Count
    Write-Host ('A750L_TEST_PORTS_STILL_BOUND=' + $boundCount)
}
if (-not $stopped -or $server.Errors.Count -ne 0 -or $all.Count -ne 5 -or
    $boundCount -ne 0 -or
    @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
    throw 'A750L_ABORT_POSTCHECK'
}
Write-Host 'A750L_RESULTS_BEGIN'
$all | ConvertTo-Json -Depth 3
Write-Host 'A750L_RESULTS_END'
Write-Host 'A750L_NON_TARGET_L1_FIVE_LOOPBACK_CASES_PASSED=True'
Write-Host 'A750L_NO_WFP_WRITER_OR_FILTER_ACTIONS=True'
Write-Host 'A750L_INDEPENDENT_NON_TARGET_BASELINE_ONLY=True'
Write-Host 'A750L_GUEST_ZERO_PHYSICAL_NETWORK_ADAPTERS=True'
Write-Host 'A750L_PRODUCTION_NO_GO=True'
