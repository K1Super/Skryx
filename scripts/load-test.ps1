param(
    [string]$Url = "http://127.0.0.1:8082/api/templates?source=official&severity=critical&page=1&page_size=20",
    [int]$Requests = 100,
    [int]$Concurrency = 8,
    [string]$Username = $env:SKX_SMOKE_USERNAME,
    [string]$Password = $env:SKX_SMOKE_PASSWORD
)

$ErrorActionPreference = "Stop"

$typeDefinition = @'
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

public class SkryxLoadStats
{
    public int Ok;
    public int Failed;
    public double DurationSeconds;
    public double Average;
    public double P50;
    public double P95;
    public double P99;
    public double Max;
    public double Rps;
    public string[] Errors = Array.Empty<string>();
}

public static class SkryxLoadTest
{
    public static SkryxLoadStats Run(string url, int requests, int concurrency, string cookie)
    {
        int total = Math.Max(1, requests);
        int workers = Math.Max(1, Math.Min(concurrency, total));

        using var handler = new SocketsHttpHandler();
        handler.MaxConnectionsPerServer = workers;
        using var client = new HttpClient(handler);
        client.Timeout = TimeSpan.FromSeconds(30);
        if (!string.IsNullOrEmpty(cookie))
        {
            client.DefaultRequestHeaders.Add("Cookie", cookie);
        }

        // Warm up once so JIT and connection setup are excluded from the sample.
        client.GetAsync(url).GetAwaiter().GetResult();

        var latencies = new ConcurrentBag<double>();
        var errors = new ConcurrentBag<string>();
        int next = -1;

        var watch = Stopwatch.StartNew();
        var tasks = Enumerable.Range(0, workers).Select(_ => Task.Run(async () =>
        {
            while (true)
            {
                int index = Interlocked.Increment(ref next);
                if (index >= total)
                {
                    break;
                }
                var requestWatch = Stopwatch.StartNew();
                try
                {
                    using var response = await client.GetAsync(url);
                    requestWatch.Stop();
                    if (response.IsSuccessStatusCode)
                    {
                        latencies.Add(requestWatch.Elapsed.TotalMilliseconds);
                    }
                    else
                    {
                        errors.Add("HTTP " + (int)response.StatusCode);
                    }
                }
                catch (Exception ex)
                {
                    requestWatch.Stop();
                    errors.Add(ex.Message);
                }
            }
        })).ToArray();
        Task.WaitAll(tasks);
        watch.Stop();

        var values = latencies.OrderBy(value => value).ToArray();
        var stats = new SkryxLoadStats
        {
            Ok = values.Length,
            Failed = errors.Count,
            DurationSeconds = watch.Elapsed.TotalSeconds
        };
        if (values.Length > 0)
        {
            stats.Average = values.Average();
            stats.P50 = Percentile(values, 0.50);
            stats.P95 = Percentile(values, 0.95);
            stats.P99 = Percentile(values, 0.99);
            stats.Max = values[values.Length - 1];
            stats.Rps = values.Length / Math.Max(0.001, watch.Elapsed.TotalSeconds);
        }
        stats.Errors = errors.Take(3).ToArray();
        return stats;
    }

    private static double Percentile(double[] sorted, double percentile)
    {
        int index = (int)Math.Ceiling(sorted.Length * percentile) - 1;
        if (index < 0)
        {
            index = 0;
        }
        if (index >= sorted.Length)
        {
            index = sorted.Length - 1;
        }
        return sorted[index];
    }
}
'@

if (-not ("SkryxLoadTest" -as [type])) {
    Add-Type -TypeDefinition $typeDefinition
}

if (-not $Username -or -not $Password) {
    throw "缺少登录凭据：请设置 SKX_SMOKE_USERNAME 与 SKX_SMOKE_PASSWORD，或传入 -Username / -Password"
}

$origin = ([uri]$Url).GetLeftPart([System.UriPartial]::Authority)
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$body = @{ username = $Username; password = $Password } | ConvertTo-Json
Invoke-RestMethod -Uri "$origin/api/auth/login" -Method Post -Body $body `
    -ContentType "application/json" -WebSession $session -TimeoutSec 10 | Out-Null

$cookie = ($session.Cookies.GetCookies([uri]$origin) | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join "; "
if (-not $cookie) {
    throw "登录成功但未获得会话 Cookie"
}

$stats = [SkryxLoadTest]::Run($Url, $Requests, $Concurrency, $cookie)

Write-Host ""
Write-Host "Load test summary" -ForegroundColor Cyan
Write-Host "  URL         : $Url"
Write-Host "  Requests    : $($stats.Ok) ok / $($stats.Failed) failed"
Write-Host "  Concurrency : $([Math]::Min($Concurrency, [Math]::Max(1, $Requests)))"
Write-Host "  Duration    : $([Math]::Round($stats.DurationSeconds, 2)) s"
Write-Host "  Throughput  : $([Math]::Round($stats.Rps, 2)) req/s"
Write-Host "  Latency avg : $([Math]::Round($stats.Average, 2)) ms"
Write-Host "  Latency p50 : $([Math]::Round($stats.P50, 2)) ms"
Write-Host "  Latency p95 : $([Math]::Round($stats.P95, 2)) ms"
Write-Host "  Latency p99 : $([Math]::Round($stats.P99, 2)) ms"
Write-Host "  Latency max : $([Math]::Round($stats.Max, 2)) ms"

if ($stats.Failed -gt 0) {
    Write-Host ""
    Write-Host "First errors:" -ForegroundColor Red
    $stats.Errors | ForEach-Object { Write-Host "  $_" }
    exit 1
}
