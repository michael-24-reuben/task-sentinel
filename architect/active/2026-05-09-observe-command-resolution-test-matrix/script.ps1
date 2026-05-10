$tests = @(
    # === Baseline ===
    @{ name = "Baseline: observe --once"; cmd = "observe --once" },
    @{ name = "Baseline: observe --help"; cmd = "observe --help" },
    # === Mode Only ===
    @{ name = "Mode: observe --light --once"; cmd = "observe --light --once" },
    @{ name = "Mode: observe --standard --once"; cmd = "observe --standard --once" },
    @{ name = "Mode: observe --full --once"; cmd = "observe --full --once" },
    # === Duplicate Mode Handling ===
    @{ name = "Duplicate Mode: observe --light --standard --once"; cmd = "observe --light --standard --once" },
    # === Profile Only ===
    @{ name = "Profile: observe --profile=standard --once"; cmd = "observe --profile=standard --once" },
    # === Scan-Level Only ===
    @{ name = "ScanLevel: observe --scan-level=identity --once"; cmd = "observe --scan-level=identity --once" },
    # === Profile + Scan-Level Pairing ===
    @{ name = "Profile+Scan: observe --profile=standard --scan-level=identity --once"; cmd = "observe --profile=standard --scan-level=identity --once" },
    # === Mode + Override ===
    @{ name = "Mode+Profile: observe --light --profile=standard --once"; cmd = "observe --light --profile=standard --once" },
    # === Options Start Immediately ===
    @{ name = "Options immediate: observe --max-scans=2"; cmd = "observe --max-scans=2" },
    @{ name = "Options immediate: observe --interval=1000 --once"; cmd = "observe --interval=1000 --once" },
    @{ name = "Options immediate: observe --no-clear --once"; cmd = "observe --no-clear --once" },
    # === Primary Args Followed By Options ===
    @{ name = "Primary+Options: observe --light --once"; cmd = "observe --light --once" },
    @{ name = "Primary+Options: observe --light --interval=1000 --once"; cmd = "observe --light --interval=1000 --once" },
    @{ name = "Primary+Options: observe --light --profile=standard --once"; cmd = "observe --light --profile=standard --once" },
    # === Invalid Inputs ===
    @{ name = "Invalid: observe --bad --once"; cmd = "observe --bad --once" },
    @{ name = "Invalid: observe --scan-level=bad --once"; cmd = "observe --scan-level=bad --once" },
    # === Case Sensitivity ===
    @{ name = "Case: observe --LIGHT --once"; cmd = "observe --LIGHT --once" },
    @{ name = "Case: observe --profile=STANDARD --once"; cmd = "observe --profile=STANDARD --once" }
)

$cd = "C:\Users\jbeas\Repositories\Dev.web-2026\artifacts\task-sentinel"

$successCount = 0
$failCount = 0
$results = @()

foreach ($test in $tests) {
    Write-Host "================================" -ForegroundColor Cyan
    Write-Host "TEST: $($test.name)" -ForegroundColor Yellow
    Write-Host "CMD: tsx apps/observer-cli/src/main.ts $($test.cmd)" -ForegroundColor Gray
    try {
        $output = & {
            cd $cd
            tsx apps/observer-cli/src/main.ts $test.cmd 2>&1 | Select-Object -First 30
        }
        # Check for errors or exceptions
        if ($output -match "error|Error|ERROR|throw|Exception" ) {
            Write-Host "STATUS: FAILED" -ForegroundColor Red
            Write-Host "ERROR OUTPUT:" -ForegroundColor Red
            $output | ForEach-Object { Write-Host "  $_" }
            $failCount++
            $results += @{ test = $test.name; status = "FAILED"; output = $output }
        } else {
            Write-Host "STATUS: PASSED" -ForegroundColor Green
            # Show key trace lines
            $output | Where-Object { $_ -match "ARG TRACE|Observe command|Primary" } | Select-Object -First 5 | ForEach-Object { Write-Host "  $($_)" -ForegroundColor Gray }
            $successCount++
            $results += @{ test = $test.name; status = "PASSED"; output = $null }
        }
    } catch {
        Write-Host "STATUS: EXCEPTION" -ForegroundColor Red
        Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
        $failCount++
        $results += @{ test = $test.name; status = "EXCEPTION"; output = $_.Exception.Message }
    }
}
#================================

Write-Host "`n================================" -ForegroundColor Cyan
Write-Host "TEST SUMMARY" -ForegroundColor Cyan
Write-Host "================================" -ForegroundColor Cyan

Write-Host "PASSED: $successCount" -ForegroundColor Green
Write-Host "FAILED: $failCount" -ForegroundColor Red
Write-Host "`nRESULTS:" -ForegroundColor Yellow

$results | ForEach-Object {
    $status_color = if ($_.status -eq "PASSED") { "Green" } else { "Red" }
    Write-Host "$($_.status.PadRight(10)) - $($_.test)" -ForegroundColor $status_color
}


Write-Host "=== TEST A: Mode Resolution with Debug Output ===" -ForegroundColor Cyan
tsx apps/observer-cli/src/main.ts observe --light --once 2>&1 | Select-Object -First 40

Write-Host "=== TEST B: Duplicate Mode Handling ===" -ForegroundColor Cyan
tsx apps/observer-cli/src/main.ts observe --light --standard --once 2>&1 | Where-Object { $_ -match "mode|blacklist" } | Select-Object -First 15
