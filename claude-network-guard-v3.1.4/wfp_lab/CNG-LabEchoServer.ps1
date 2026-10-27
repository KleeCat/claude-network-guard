# CNG v3.1.4 isolated LAB ONLY. Bind to 127.0.0.1 and ::1 exclusively.
# Runs a local-only echo server for TCP and UDP. Ctrl+C to stop.
# Can run in stock Windows PowerShell 5.1 (Add-Type, .NET Framework).
$ErrorActionPreference = 'Stop'
$vm = Get-CimInstance Win32_ComputerSystem
if ($vm.Manufacturer -ne 'Microsoft Corporation' -or $vm.Model -ne 'Virtual Machine') {
    throw 'LAB_ONLY: run the local echo server only inside the isolated Hyper-V test VM'
}
$up = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
if ($up.Count -ne 0) { throw 'LAB_ONLY: an active network adapter was detected' }
$code = @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Text;
using System.Threading;

public static class CngLabEchoServer {
    static volatile bool running = false;
    static readonly List<Socket> allSockets = new List<Socket>();
    static readonly List<Thread> allThreads = new List<Thread>();
    static readonly byte[] Ping = Encoding.ASCII.GetBytes("CNG_LAB_PING_001");
    static readonly byte[] Ack = Encoding.ASCII.GetBytes("CNG_LAB_ACK_001");

    static Socket BindTcp(IPAddress ip, int port) {
        Socket s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6) s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
            s.Bind(new IPEndPoint(ip, port));
            s.Listen(10);
            return s;
        } catch { s.Close(); throw; }
    }
    static Socket BindUdp(IPAddress ip, int port) {
        Socket s = new Socket(ip.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6) s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
            s.Bind(new IPEndPoint(ip, port));
            return s;
        } catch { s.Close(); throw; }
    }
    static void TcpWorker(object obj) {
        Socket listener = (Socket)obj;
        while (running) {
            Socket client = null;
            try { client = listener.Accept(); }
            catch (SocketException) { if (!running) break; }
            catch (ObjectDisposedException) { break; }
            finally { if (client != null) client.Close(); }
        }
    }
    static void UdpWorker(object obj) {
        Socket sock = (Socket)obj;
        while (running) {
            EndPoint remote = (sock.AddressFamily == AddressFamily.InterNetworkV6)
                ? (EndPoint)new IPEndPoint(IPAddress.IPv6Any, 0)
                : (EndPoint)new IPEndPoint(IPAddress.Any, 0);
            byte[] buffer = new byte[128];
            try {
                int size = sock.ReceiveFrom(buffer, ref remote);
                if (size != Ping.Length) continue;
                bool match = true;
                for (int i = 0; i < size; i++) if (buffer[i] != Ping[i]) { match = false; break; }
                if (match) sock.SendTo(Ack, remote);
            } catch (SocketException) { if (!running) break; }
              catch (ObjectDisposedException) { break; }
        }
    }
    static void Launch(Socket s, bool tcp) {
        allSockets.Add(s);
        Thread t = new Thread(tcp ? new ParameterizedThreadStart(TcpWorker)
                                  : new ParameterizedThreadStart(UdpWorker));
        t.IsBackground = true;
        allThreads.Add(t);
        t.Start(s);
    }
    public static void Start() {
        if (running) throw new InvalidOperationException("Already running");
        IPAddress v4 = IPAddress.Parse("127.0.0.1");
        IPAddress v6 = IPAddress.IPv6Loopback;
        // Open everything before announcing READY. If binding fails, close all.
        List<Socket> candidates = new List<Socket>();
        try {
            candidates.Add(BindTcp(v4, 7898));
            candidates.Add(BindTcp(v4, 7899));
            candidates.Add(BindUdp(v4, 7898));
            candidates.Add(BindTcp(v6, 7898));
            candidates.Add(BindUdp(v6, 7898));
            running = true;
            Launch(candidates[0], true);
            Launch(candidates[1], true);
            Launch(candidates[2], false);
            Launch(candidates[3], true);
            Launch(candidates[4], false);
            Console.WriteLine("CNG_LOOPBACK_SERVER_READY");
            Console.WriteLine("TCP 127.0.0.1:7898 and :7899, TCP [::1]:7898");
            Console.WriteLine("UDP 127.0.0.1:7898, UDP [::1]:7898");
            Console.WriteLine("No non-loopback bindings. Press Ctrl+C to stop.");
        } catch {
            running = false;
            foreach (Socket s in candidates) try { s.Close(); } catch { }
            throw;
        }
    }
    public static void Stop() {
        running = false;
        foreach (Socket s in allSockets) try { s.Close(); } catch { }
        foreach (Thread t in allThreads) try { t.Join(1000); } catch { }
        allSockets.Clear(); allThreads.Clear();
    }
}
'@

Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop
try {
    [CngLabEchoServer]::Start()
    while ($true) { Start-Sleep -Seconds 1 }
} finally {
    [CngLabEchoServer]::Stop()
    Write-Host 'CNG_LOOPBACK_SERVER_STOPPED'
}
