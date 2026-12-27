$ErrorActionPreference = "Stop"

$root = Join-Path $PSScriptRoot "sample-data"
New-Item -ItemType Directory -Force -Path (Join-Path $root "logs") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $root "src") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $root "config") | Out-Null

$endpoints = @(
    @{ Path = "/api/health"; Min = 5; Max = 35 },
    @{ Path = "/api/items"; Min = 20; Max = 220 },
    @{ Path = "/api/search"; Min = 150; Max = 2450 },
    @{ Path = "/api/checkout"; Min = 400; Max = 3890 },
    @{ Path = "/api/reports/export"; Min = 900; Max = 5120 }
)

$rng = [System.Random]::new(42)
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

for ($fileIdx = 1; $fileIdx -le 2; $fileIdx++) {
    $logPath = Join-Path $root "logs\app-$fileIdx.log"
    $sb = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt 25000; $i++) {
        $ep = $endpoints[$rng.Next(0, $endpoints.Count)]
        $ms = $rng.Next($ep.Min, $ep.Max + 1)
        if ($i % 350 -eq 0) {
            $level = "ERROR"
            $msg = "500 internal error: database timeout while querying orders req=$($rng.Next(1000,9999))"
            if ($ms -lt 1800) { $ms = 1800 }
        } elseif ($i % 120 -eq 0) {
            $level = "WARN"
            $msg = "retrying upstream connection after timeout"
        } else {
            $level = "INFO"
            $msg = if ($i % 2 -eq 0) { "request completed successfully" } else { "cache hit for session key" }
        }
        [void]$sb.AppendLine("2026-12-26T10:00:00Z [$level] GET $($ep.Path) status=200 duration=${ms}ms msg=`"$msg`"")
    }
    [System.IO.File]::WriteAllText($logPath, $sb.ToString(), $utf8NoBom)
}

$handlerPy = @(
    "def fetch_checkout():",
    "    endpoint = '/api/checkout'",
    "    # Synthetic test token format for scanner verification only",
    "    demo_key = 'sk-FAKE_TEST_TOKEN_0123456789ABCDEF'",
    "    return endpoint, demo_key"
) -join "`n"
[System.IO.File]::WriteAllText((Join-Path $root "src\handler.py"), $handlerPy + "`n", $utf8NoBom)

$sampleEnv = @(
    "APP_ENV=demo",
    "TIMEOUT_MS=1500",
    "SYNTHETIC_AWS_SAMPLE=AKIA0000000000000000"
) -join "`n"
[System.IO.File]::WriteAllText((Join-Path $root "config\sample.env"), $sampleEnv + "`n", $utf8NoBom)

Write-Host "Created sample-data/ with 50,000 log lines, handler.py, and sample.env"
