param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$TargetHost,

    [Parameter(Mandatory = $true, Position = 1)]
    [int]$TargetPort,

    [Parameter(Position = 2)]
    [int]$LocalPort = 0,

    [string]$ProxyHost = '127.0.0.1',
    [int]$ProxyPort = 11080
)

$ErrorActionPreference = 'Stop'

$cs = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

public class Socks5TcpForwarder : IDisposable
{
    private readonly TcpListener _listener;
    private readonly string _proxyHost;
    private readonly int _proxyPort;
    private readonly string _targetHost;
    private readonly int _targetPort;
    private volatile bool _stop = false;
    private readonly Thread _acceptThread;

    public int LocalPort { get; private set; }

    public Socks5TcpForwarder(string proxyHost, int proxyPort, string targetHost, int targetPort, int localPort)
    {
        _proxyHost = proxyHost;
        _proxyPort = proxyPort;
        _targetHost = targetHost;
        _targetPort = targetPort;
        _listener = new TcpListener(IPAddress.Loopback, localPort);
        _listener.Start();
        LocalPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptThread = new Thread(AcceptLoop) { IsBackground = true };
        _acceptThread.Start();
    }

    private void AcceptLoop()
    {
        while (!_stop)
        {
            TcpClient client = null;
            try
            {
                client = _listener.AcceptTcpClient();
            }
            catch
            {
                if (_stop) break;
                continue;
            }
            Thread t = new Thread(HandleClient) { IsBackground = true };
            t.Start(client);
        }
    }

    private static void ReadExact(Stream stream, byte[] buffer, int offset, int count)
    {
        int readTotal = 0;
        while (readTotal < count)
        {
            int n = stream.Read(buffer, offset + readTotal, count - readTotal);
            if (n <= 0) throw new EndOfStreamException("Unexpected EOF during SOCKS5 handshake");
            readTotal += n;
        }
    }

    private void HandleClient(object obj)
    {
        TcpClient client = (TcpClient)obj;
        TcpClient upstream = null;
        try
        {
            client.NoDelay = true;
            upstream = new TcpClient();
            upstream.NoDelay = true;
            upstream.Connect(_proxyHost, _proxyPort);

            NetworkStream ps = upstream.GetStream();
            ps.ReadTimeout = 15000;
            ps.WriteTimeout = 15000;

            // 1. Greeting: VER=5, NMETHODS=1, NO AUTH=0x00
            ps.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
            ps.Flush();

            byte[] greetResp = new byte[2];
            ReadExact(ps, greetResp, 0, 2);
            if (greetResp[0] != 0x05 || greetResp[1] != 0x00)
            {
                throw new InvalidOperationException(string.Format("SOCKS5 auth failed: VER=0x{0:X2} METHOD=0x{1:X2}", greetResp[0], greetResp[1]));
            }

            // 2. CONNECT request (IPv4 ATYP=0x01 or domain ATYP=0x03 for remote DNS)
            IPAddress ipAddr;
            byte[] req;
            if (IPAddress.TryParse(_targetHost, out ipAddr) && ipAddr.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] ipBytes = ipAddr.GetAddressBytes();
                req = new byte[10];
                req[0] = 0x05;
                req[1] = 0x01; // CONNECT
                req[2] = 0x00; // RSV
                req[3] = 0x01; // IPv4
                Buffer.BlockCopy(ipBytes, 0, req, 4, 4);
                req[8] = (byte)((_targetPort >> 8) & 0xFF);
                req[9] = (byte)(_targetPort & 0xFF);
            }
            else if (IPAddress.TryParse(_targetHost, out ipAddr) && ipAddr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] ipBytes = ipAddr.GetAddressBytes();
                req = new byte[22];
                req[0] = 0x05;
                req[1] = 0x01;
                req[2] = 0x00;
                req[3] = 0x04; // IPv6
                Buffer.BlockCopy(ipBytes, 0, req, 4, 16);
                req[20] = (byte)((_targetPort >> 8) & 0xFF);
                req[21] = (byte)(_targetPort & 0xFF);
            }
            else
            {
                byte[] hostBytes = Encoding.ASCII.GetBytes(_targetHost);
                if (hostBytes.Length > 255) throw new ArgumentException("TargetHost exceeds 255 bytes");
                req = new byte[7 + hostBytes.Length];
                req[0] = 0x05;
                req[1] = 0x01;
                req[2] = 0x00;
                req[3] = 0x03; // DOMAINNAME
                req[4] = (byte)hostBytes.Length;
                Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
                req[5 + hostBytes.Length] = (byte)((_targetPort >> 8) & 0xFF);
                req[6 + hostBytes.Length] = (byte)(_targetPort & 0xFF);
            }

            ps.Write(req, 0, req.Length);
            ps.Flush();

            byte[] repHead = new byte[4];
            ReadExact(ps, repHead, 0, 4);
            if (repHead[0] != 0x05 || repHead[1] != 0x00)
            {
                throw new InvalidOperationException(string.Format("SOCKS5 CONNECT failed: REP=0x{0:X2} to {1}:{2}", repHead[1], _targetHost, _targetPort));
            }

            int atyp = repHead[3];
            int addrLen;
            if (atyp == 0x01)
            {
                addrLen = 4;
            }
            else if (atyp == 0x04)
            {
                addrLen = 16;
            }
            else if (atyp == 0x03)
            {
                byte[] lenBuf = new byte[1];
                ReadExact(ps, lenBuf, 0, 1);
                addrLen = lenBuf[0];
            }
            else
            {
                throw new InvalidOperationException(string.Format("Unknown SOCKS5 ATYP=0x{0:X2}", atyp));
            }

            byte[] skip = new byte[addrLen + 2];
            ReadExact(ps, skip, 0, skip.Length);

            // Reset timeouts for long-lived sessions
            ps.ReadTimeout = Timeout.Infinite;
            ps.WriteTimeout = Timeout.Infinite;

            NetworkStream cs = client.GetStream();
            Thread up = new Thread(() => Pump(cs, ps)) { IsBackground = true };
            Thread dn = new Thread(() => Pump(ps, cs)) { IsBackground = true };
            up.Start();
            dn.Start();
            up.Join();
            dn.Join();
        }
        catch (Exception ex)
        {
            string msg = ex.GetType().Name + ": " + ex.Message;
            if (ex.InnerException != null) msg += " (" + ex.InnerException.Message + ")";
            Console.Error.WriteLine("[proxy-fwd] " + msg);
        }
        finally
        {
            try { client.Close(); } catch { }
            try { if (upstream != null) upstream.Close(); } catch { }
        }
    }

    private static void Pump(Stream src, Stream dst)
    {
        byte[] buf = new byte[16384];
        try
        {
            int n;
            while ((n = src.Read(buf, 0, buf.Length)) > 0)
            {
                dst.Write(buf, 0, n);
                dst.Flush();
            }
        }
        catch { }
        finally
        {
            try { src.Close(); } catch { }
            try { dst.Close(); } catch { }
        }
    }

    public void Dispose()
    {
        _stop = true;
        try { _listener.Stop(); } catch { }
    }
}
'@

if (-not ('Socks5TcpForwarder' -as [type])) {
    Add-Type -TypeDefinition $cs -Language CSharp
}

$fwd = New-Object Socks5TcpForwarder($ProxyHost, $ProxyPort, $TargetHost, $TargetPort, $LocalPort)
try {
    $lp = $fwd.LocalPort
    Write-Host ("[proxy-fwd] 127.0.0.1:{0} -> {1}:{2} (przez SOCKS5 {3}:{4})" -f $lp, $TargetHost, $TargetPort, $ProxyHost, $ProxyPort) -ForegroundColor Green
    switch ($TargetPort) {
        3389 { Write-Host ("  RDP:   mstsc /v:127.0.0.1:{0}" -f $lp) -ForegroundColor Cyan }
        5985 { Write-Host ("  WinRM: Enter-PSSession -ComputerName 127.0.0.1 -Port {0} -Credential (Get-Credential)" -f $lp) -ForegroundColor Cyan }
        5986 { Write-Host ("  WinRM: Enter-PSSession -ComputerName 127.0.0.1 -Port {0} -UseSSL -Credential (Get-Credential)" -f $lp) -ForegroundColor Cyan }
        22   { Write-Host ("  SSH:   ssh -p {0} <user>@127.0.0.1" -f $lp) -ForegroundColor Cyan }
        default { Write-Host ("  TCP:   127.0.0.1:{0}" -f $lp) -ForegroundColor Cyan }
    }
    Write-Host "  (Ctrl+C aby zamknac forward)" -ForegroundColor DarkGray
    while ($true) {
        Start-Sleep -Milliseconds 500
    }
} finally {
    $fwd.Dispose()
}
