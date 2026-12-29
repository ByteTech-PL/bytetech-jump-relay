# Keep the private status URL inside the existing PowerShell process.
Add-Type -AssemblyName System.Net.Http

function New-BtStatusClient {
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(8)
    return $client
}

function Test-BtSlotAlive {
    param([uri]$Url, $Client)

    if (!$Url.IsAbsoluteUri -or $Url.Scheme -ne 'https') {
        throw 'Session checks require HTTPS.'
    }
    $response = $null
    try {
        $mode = [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead
        $response = $Client.GetAsync($Url, $mode).GetAwaiter().GetResult()
        $status = [int]$response.StatusCode
    } catch {
        # Only known transient failures may use the existing retry interval.
        $temporary = $false
        for ($cause = $_.Exception; $null -ne $cause; $cause = $cause.InnerException) {
            if ($cause -is [System.Security.Authentication.AuthenticationException]) {
                throw 'Session certificate validation failed.'
            }
            if ($cause -is [System.Net.WebException]) {
                if ($cause.Status -in 'TrustFailure', 'SecureChannelFailure') {
                    throw 'Session certificate validation failed.'
                }
                if ($cause.Status -in 'Timeout', 'NameResolutionFailure', 'ConnectFailure') {
                    $temporary = $true
                }
            }
            if ($cause -is [System.OperationCanceledException] -or
                $cause -is [System.TimeoutException] -or $cause -is [System.Net.Sockets.SocketException]) {
                $temporary = $true
            }
        }
        if ($temporary) { return $true }
        throw 'Session status could not be verified.'
    } finally {
        if ($null -ne $response) { $response.Dispose() }
    }
    if ($status -eq 401) { return $false }
    if ($status -eq 200 -or $status -eq 429 -or $status -ge 500) { return $true }
    throw 'Unexpected session status.'
}
