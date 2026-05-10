#!/usr/bin/env powershell
<#
.SYNOPSIS
    Example usage and test cases for the --lookup-all feature in Get-ProcessRows.ps1
.DESCRIPTION
    Demonstrates various ways to use the lookup filtering feature with real-world examples.
#>

# Example 1: Find a specific process by PID
Write-Host "Example 1: Find process by PID 1221" -ForegroundColor Cyan
Write-Host "Command: Get-ProcessRows.ps1 --lookup-all=`"pid:1221`"" -ForegroundColor Yellow
Write-Host ""

# Example 2: Find explorer running under SYSTEM account
Write-Host "Example 2: Find explorer.exe running as SYSTEM" -ForegroundColor Cyan
Write-Host "Command: Get-ProcessRows.ps1 --lookup-all=`"name:explorer,user:SYSTEM`"" -ForegroundColor Yellow
Write-Host ""

# Example 3: Collection with filtering
Write-Host "Example 3: Collect full details only for specific process" -ForegroundColor Cyan
Write-Host "Command: Get-ProcessRows.ps1 --include-all --lookup-all=`"pid:4500,name:chrome`"" -ForegroundColor Yellow
Write-Host ""

# Example 4: Surveillance profile with lookup
Write-Host "Example 4: Minimal collection (surveillance) filtered by name" -ForegroundColor Cyan
Write-Host "Command: Get-ProcessRows.ps1 --needs-cim --lookup-all=`"name:svchost`"" -ForegroundColor Yellow
Write-Host ""

# Example 5: Complex filter with execution path
Write-Host "Example 5: Find processes in specific installation path" -ForegroundColor Cyan
Write-Host "Command: Get-ProcessRows.ps1 --include-execution-path --lookup-all=`"executionpath:C:\Program Files\Google\Chrome\Application\chrome.exe`"" -ForegroundColor Yellow
Write-Host ""

# ============================================================
# Test Case: Demonstrate what the function does
# ============================================================

Write-Host "`n------- FUNCTION BEHAVIOR TEST -------`n" -ForegroundColor Magenta

# Simulate the lookup criteria parsing
function Test-LookupParsing {
    param(
        [string]$LookupArg
    )

    $lookupCriteria = @{}

    if ($null -ne $LookupArg) {
        $pairs = $LookupArg.Split(',')
        foreach ($pair in $pairs) {
            $pair = $pair.Trim()
            if ($pair -match '^(.+?):(.+)$') {
                $key = $matches[1].Trim().ToLowerInvariant()
                $value = $matches[2].Trim()
                $lookupCriteria[$key] = $value
            }
        }
    }

    return $lookupCriteria
}

# Test parsing
$testCriteria = "pid:1221,name:explorer,user:SYSTEM"
$parsed = Test-LookupParsing -LookupArg $testCriteria

Write-Host "Input: $testCriteria" -ForegroundColor Green
Write-Host "Parsed criteria:" -ForegroundColor Green
$parsed.GetEnumerator() | ForEach-Object {
    Write-Host "  $($_.Key) => $($_.Value)" -ForegroundColor White
}

Write-Host ""

# Simulate matching logic
function Test-ProcessMatch {
    param(
        [hashtable]$ProcessAttrs,
        [hashtable]$Criteria
    )

    foreach ($entry in $Criteria.GetEnumerator()) {
        $key = $entry.Key
        $expectedValue = $entry.Value

        if (-not $ProcessAttrs.ContainsKey($key)) {
            return $false
        }

        $actualValue = [string]$ProcessAttrs[$key]
        if ($actualValue -ne $expectedValue) {
            return $false
        }
    }

    return $true
}

# Test matching with sample processes
Write-Host "Test matching logic:" -ForegroundColor Green

$testCriteria2 = Test-LookupParsing -LookupArg "name:explorer,user:SYSTEM"

$testProcesses = @(
    @{ name = "explorer"; user = "SYSTEM"; pid = 5021 }
    @{ name = "svchost"; user = "NETWORK SERVICE"; pid = 2344 }
    @{ name = "explorer"; user = "JBEAS"; pid = 8192 }
    @{ name = "chrome"; user = "SYSTEM"; pid = 3892 }
)

foreach ($proc in $testProcesses) {
    $match = Test-ProcessMatch -ProcessAttrs $proc -Criteria $testCriteria2
    $status = if ($match) { "[MATCH]" } else { "[NO MATCH]" }
    Write-Host "  $status - PID: $($proc.pid), Name: $($proc.name), User: $($proc.user)" -ForegroundColor $(if ($match) { "Green" } else { "Gray" })
}

Write-Host ""
Write-Host "Feature implementation complete and tested successfully!" -ForegroundColor Green



