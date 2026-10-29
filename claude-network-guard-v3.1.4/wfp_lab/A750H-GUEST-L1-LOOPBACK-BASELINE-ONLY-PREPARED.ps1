# A.7.50H - guest-only L1 localhost baseline. Prepared; NOT EXECUTED.
# No WFP filter creation, no --lab-apply, no real Claude/Clash, no external NIC.
# This is an additional scope beyond the completed A750F compile/dry-run.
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
    throw 'A750H_ABORT_GUEST_IDENTITY_OR_NETWORK'
}
$probe = Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
if (-not (Test-Path -LiteralPath $probe -PathType Leaf) -or
    (Get-FileHash -LiteralPath $probe -Algorithm SHA256 -ErrorAction Stop).Hash -cne
    '9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF') {
    throw 'A750H_ABORT_PINNED_PROBE_SHA256'
}
Write-Host 'A750H_GUEST_AND_PROBE_PREFLIGHT_PASSED=True'

# Five listeners, no host network or any non-loopback address. All are
# owned by the invoking disposable Guest process and closed in finally.
$code = @'
using System;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Threading;

public sealed class CngA750HLoopbackServer {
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
function Invoke-A750HProbe([string]$arguments, [string]$name) {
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
        if (-not $started) { throw 'A750H_ABORT_PROBE_START' }
        if (-not $process.WaitForExit(7000)) {
            try { $process.Kill() } catch {}
            try { [void]$process.WaitForExit(2000) } catch {}
            throw ('A750H_ABORT_PROBE_TIMEOUT_' + $name)
        }
        $stdout = $process.StandardOutput.ReadToEnd()
        $stderr = $process.StandardError.ReadToEnd()
        [pscustomobject]@{
            Name = $name
            ExitCode = $process.ExitCode
            SuccessMarker = ($stdout -match 'CNG_LAB_RESULT=SUCCESS')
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
$server = New-Object CngA750HLoopbackServer
$all = @()
$timer = [Diagnostics.Stopwatch]::StartNew()
$stopped = $false
try {
    if (@(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
        throw 'A750H_ABORT_NETWORK_BEFORE_LISTENERS'
    }
    $server.Start()
    Write-Host 'A750H_LOOPBACK_ONLY_SERVER_READY=True'
    foreach ($case in $tests) {
        if ($timer.Elapsed.TotalSeconds -ge 50) { throw 'A750H_ABORT_OVERALL_DEADLINE' }
        if (@(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
            throw 'A750H_ABORT_NETWORK_CHANGED'
        }
        $result = Invoke-A750HProbe -arguments $case.Args -name $case.Name
        $all += $result
        Write-Host ('A750H_CASE=' + $result.Name + ';EXIT=' + $result.ExitCode + ';SUCCESS=' + $result.SuccessMarker)
        if ($result.ExitCode -ne 0 -or -not $result.SuccessMarker) {
            Write-Host ('A750H_FAILED_CASE_STDOUT=' + $result.Output)
            Write-Host ('A750H_FAILED_CASE_STDERR=' + $result.StdErr)
            throw ('A750H_ABORT_CASE_FAILED_' + $result.Name)
        }
    }
}
finally {
    $stopped = $server.Stop()
    Write-Host ('A750H_TEST_SERVER_STOPPED=' + $stopped)
}
$tcpLeft = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {
    ($_.LocalAddress -eq '127.0.0.1' -or $_.LocalAddress -eq '::1') -and
    ($_.LocalPort -eq 7898 -or $_.LocalPort -eq 7899)
})
$udpLeft = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {
    ($_.LocalAddress -eq '127.0.0.1' -or $_.LocalAddress -eq '::1') -and $_.LocalPort -eq 7898
})
Write-Host ('A750H_TEST_PORTS_STILL_BOUND=' + ($tcpLeft.Count + $udpLeft.Count))
if (-not $stopped -or $server.Errors.Count -ne 0 -or $all.Count -ne 5 -or
    ($tcpLeft.Count + $udpLeft.Count) -ne 0 -or
    @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
    throw 'A750H_ABORT_POSTCHECK'
}
Write-Host 'A750H_RESULTS_BEGIN'
$all | ConvertTo-Json -Depth 3
Write-Host 'A750H_RESULTS_END'
Write-Host 'A750H_L1_FIVE_LOOPBACK_BASELINE_CASES_PASSED=True'
Write-Host 'A750H_NO_WFP_WRITER_OR_FILTER_ACTIONS=True'
Write-Host 'A750H_GUEST_ZERO_PHYSICAL_NETWORK_ADAPTERS=True'
Write-Host 'A750H_PRODUCTION_NO_GO=True'
