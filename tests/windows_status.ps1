# Exercise only the standalone HTTP status helper with an in-memory client.
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'windows_status.ps1')

$real = New-BtStatusClient
try {
    if ($real.Timeout.TotalSeconds -ne 8) { throw 'Unexpected timeout' }
} finally {
    $real.Dispose()
}

$sample = [uri]'https://status.example.invalid/fixture'
$stub = [pscustomobject]@{ Status = 200; Problem = $null; Calls = 0 }
$stub | Add-Member -MemberType ScriptMethod -Name GetAsync -Value {
    param($Address, $Mode)
    $this.Calls += 1
    if ($Address -ne $sample -or $Mode -ne [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead) {
        throw 'Unexpected request'
    }
    $result = [System.Threading.Tasks.TaskCompletionSource[System.Net.Http.HttpResponseMessage]]::new()
    if ($this.Problem) {
        $result.SetException($this.Problem)
    } else {
        # Windows PowerShell 5.1 can receive HTTP 429 but its enum lacks a named value.
        $statusCode = [System.Enum]::ToObject([System.Net.HttpStatusCode], [int]$this.Status)
        $result.SetResult([System.Net.Http.HttpResponseMessage]::new($statusCode))
    }
    return $result.Task
}
foreach ($number in @(200, 401, 429, 503)) {
    $stub.Status = $number
    if ((Test-BtSlotAlive -Url $sample -Client $stub) -ne ($number -ne 401)) {
        throw 'Unexpected status decision'
    }
}
$stub.Problem = [System.TimeoutException]::new('private fixture')
if (!(Test-BtSlotAlive -Url $sample -Client $stub)) { throw 'Expected temporary failure' }
function Assert-StatusFailure($Address, $Expected) {
    $actual = ''
    try { $null = Test-BtSlotAlive -Url $Address -Client $stub }
    catch { $actual = $_.Exception.Message }
    if ($actual -ne $Expected) { throw 'Unexpected error classification' }
}
$stub.Problem = [System.Security.Authentication.AuthenticationException]::new('private fixture')
Assert-StatusFailure $sample 'Session certificate validation failed.'
$stub.Problem = [System.Net.WebException]::new('private fixture', [System.Net.WebExceptionStatus]::TrustFailure)
Assert-StatusFailure $sample 'Session certificate validation failed.'
$stub.Problem = $null
$stub.Status = 302
Assert-StatusFailure $sample 'Unexpected session status.'
Assert-StatusFailure ([uri]'http://status.example.invalid/') 'Session checks require HTTPS.'
if ($stub.Calls -ne 8) { throw 'Unexpected call count' }
Write-Output 'Windows status checks passed'
