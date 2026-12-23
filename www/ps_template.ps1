$ErrorActionPreference = 'Stop'

# Wymus wylacznie TLS 1.2 (bez Tls13/12288, ktore psuje Schannel/ClientWebSocket w PS 5.1 / .NET 4.8 na Win10/WS2019)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# Wyczysc ewentualny stary ScriptBlock z poprzedniego uruchomienia (C# ponizej ustawia thread-safe delegate)
[Net.ServicePointManager]::ServerCertificateValidationCallback = $null

# Sprawdz czy WinRM (5985) slucha lokalnie; jesli nie i dzialamy jako Admin, wlacz Enable-PSRemoting
$winrmOk = $false
try {
    $probe = New-Object System.Net.Sockets.TcpClient
    $iar = $probe.BeginConnect('127.0.0.1', 5985, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne(500, $false) -and $probe.Connected) {
        $probe.EndConnect($iar)
        $winrmOk = $true
    }
    $probe.Close()
} catch { }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($winrmOk) {
    Write-Host "WinRM (5985): OK" -ForegroundColor Green
} else {
    if ($isAdmin) {
        Write-Host "WinRM (5985) nie nasluchuje - wlaczam Enable-PSRemoting..." -ForegroundColor Yellow
        try {
            Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
            Write-Host "WinRM (5985): wlaczony" -ForegroundColor Green
        } catch {
            Write-Warning ("Nie udalo sie wlaczyc WinRM: " + $_.Exception.Message)
        }
    } else {
        Write-Host "WinRM (5985) wylaczony (brak uprawnien Admina - RDP/SOCKS5 nadal zadzialaja)." -ForegroundColor Yellow
    }
}

if ($isAdmin) {
    try {
        New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'LocalAccountTokenFilterPolicy' -Value 1 -PropertyType DWord -Force | Out-Null
    } catch {
        Write-Warning ("Nie udalo sie ustawic LocalAccountTokenFilterPolicy: " + $_.Exception.Message)
    }
}

$cs = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Threading;

public class WsTcpProxy : IDisposable
{
    private readonly TcpListener _listener;
    private readonly string _wsUrl;
    private volatile bool _stop = false;
    private readonly Thread _acceptThread;

    public int LocalPort { get; private set; }

    public WsTcpProxy(string wsUrl)
    {
        ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
        _wsUrl = wsUrl;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        LocalPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptThread = new Thread(AcceptLoop) { IsBackground = true };
        _acceptThread.Start();
    }

    private void AcceptLoop()
    {
        while (!_stop)
        {
            TcpClient local = null;
            try
            {
                local = _listener.AcceptTcpClient();
            }
            catch
            {
                if (_stop) break;
                continue;
            }
            Thread t = new Thread(HandleClient) { IsBackground = true };
            t.Start(local);
        }
    }

    private void HandleClient(object obj)
    {
        TcpClient local = (TcpClient)obj;
        ClientWebSocket ws = null;
        CancellationTokenSource cts = new CancellationTokenSource();
        try
        {
            local.NoDelay = true;
            ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
            ws.ConnectAsync(new Uri(_wsUrl), cts.Token).GetAwaiter().GetResult();

            NetworkStream lstream = local.GetStream();

            Thread up = new Thread(delegate()
            {
                byte[] buf = new byte[16384];
                try
                {
                    int n;
                    while ((n = lstream.Read(buf, 0, buf.Length)) > 0)
                    {
                        ws.SendAsync(new ArraySegment<byte>(buf, 0, n), WebSocketMessageType.Binary, true, cts.Token).GetAwaiter().GetResult();
                    }
                }
                catch { }
                finally
                {
                    try { cts.Cancel(); } catch { }
                    try { lstream.Close(); } catch { }
                }
            }) { IsBackground = true };

            Thread dn = new Thread(delegate()
            {
                byte[] buf = new byte[16384];
                try
                {
                    while (ws.State == WebSocketState.Open)
                    {
                        WebSocketReceiveResult res = ws.ReceiveAsync(new ArraySegment<byte>(buf), cts.Token).GetAwaiter().GetResult();
                        if (res.MessageType == WebSocketMessageType.Close)
                        {
                            break;
                        }
                        if (res.Count > 0)
                        {
                            lstream.Write(buf, 0, res.Count);
                            lstream.Flush();
                        }
                    }
                }
                catch { }
                finally
                {
                    try { cts.Cancel(); } catch { }
                    try { lstream.Close(); } catch { }
                }
            }) { IsBackground = true };

            up.Start();
            dn.Start();
            up.Join();
            dn.Join();
        }
        catch (Exception ex)
        {
            string msg = ex.GetType().Name + ": " + ex.Message;
            if (ex.InnerException != null) msg += " (" + ex.InnerException.Message + ")";
            Console.Error.WriteLine("[WsTcpProxy] " + msg);
        }
        finally
        {
            try { cts.Cancel(); } catch { }
            try { local.Close(); } catch { }
            try { if (ws != null) ws.Dispose(); } catch { }
            try { cts.Dispose(); } catch { }
        }
    }

    public void Dispose()
    {
        _stop = true;
        try { _listener.Stop(); } catch { }
    }
}
'@

if (-not ('WsTcpProxy' -as [type])) {
    Add-Type -TypeDefinition $cs -Language CSharp
}

$wsUrl = '{{WS_URL}}'
$proxy = New-Object WsTcpProxy($wsUrl)
$kh = Join-Path $env:TEMP 'relay_cf_known_hosts'
try {
    Write-Host ("Polaczenie WebSocket (Slot {{SLOT}}) -> " + $wsUrl + " (lokalny proxy 127.0.0.1:" + $proxy.LocalPort + ")...") -ForegroundColor Cyan
    & ssh.exe -N -o StrictHostKeyChecking=no -o "UserKnownHostsFile=$kh" -o ServerAliveInterval=15 {{FWD_ARGS}} -p $proxy.LocalPort relay@127.0.0.1
} finally {
    $proxy.Dispose()
    Remove-Item -Force $kh -ErrorAction SilentlyContinue
}
