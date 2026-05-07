#Requires -Version 5.1
<#
.SYNOPSIS
    Collects per-process metrics and emits a JSON array whose objects match WindowsProcessRow.
.DESCRIPTION
    Controlled entirely by boolean CLI flags (--flag / --flag=true|false).
    "include-*" flags gate which fields appear in the output.
    "needs-*"   flags gate which expensive data sources are initialised;
                the TypeScript caller sets both based on what it requested.
.OUTPUTS
    A single JSON array written to stdout — one element per running process.
#>

# ============================================================
# Argument parser (fixed to use $script:args so the loop sees
# the script-level positional parameters from inside the function)
# ============================================================

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'

function Import-ModuleFromPsHomeIfPresent {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ModuleName
    )

    try {
        if (Get-Command -Name $ModuleName -ErrorAction SilentlyContinue) {
            return
        }

        $moduleManifestPath = Join-Path $PSHOME "Modules\$ModuleName\$ModuleName.psd1"
        if (Test-Path -LiteralPath $moduleManifestPath) {
            Import-Module -Name $moduleManifestPath -ErrorAction Stop | Out-Null
            return
        }

        Import-Module -Name $ModuleName -ErrorAction Stop | Out-Null
    } catch {
        Write-Verbose "Module import failed for $ModuleName :: $($_.Exception.Message)"
    }
}

function Get-Sha256Hex {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LiteralPath
    )

    if (Get-Command -Name Get-FileHash -ErrorAction SilentlyContinue) {
        return (Get-FileHash -Algorithm SHA256 -LiteralPath $LiteralPath -ErrorAction Stop).Hash
    }

    $stream = [System.IO.File]::Open($LiteralPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $sha256.ComputeHash($stream)
        } finally {
            $sha256.Dispose()
        }

        return ([System.BitConverter]::ToString($hashBytes)).Replace('-', '')
    } finally {
        $stream.Dispose()
    }
}

Import-ModuleFromPsHomeIfPresent -ModuleName 'Microsoft.PowerShell.Utility'
Import-ModuleFromPsHomeIfPresent -ModuleName 'Microsoft.PowerShell.Security'

function Get-BoolArg {
    param(
        [string]$Name,
        [bool]$Default = $false
    )

    $prefix = "--$Name"
    $result = $Default
    $includeAllApplies = $Name -like "include-*" -or $Name -like "needs-*"

    foreach ($arg in $script:args) {
        if ($includeAllApplies -and $arg -ieq "--include-all") {
            $result = $true
            continue
        }

        if ($arg -ieq $prefix) {
            $result = $true
            continue
        }

        if ($arg -like "$prefix=*") {
            $value = $arg.Substring($prefix.Length + 1).Trim()

            switch ($value.ToLowerInvariant()) {
                "true"  { $result = $true; continue }
                "1"     { $result = $true; continue }
                "yes"   { $result = $true; continue }
                "on"    { $result = $true; continue }

                "false" { $result = $false; continue }
                "0"     { $result = $false; continue }
                "no"    { $result = $false; continue }
                "off"   { $result = $false; continue }
            }
        }
    }

    return $result
}

# ---- Feature flags ----
$includeParentPid         = Get-BoolArg "include-parent-pid"
$includeExecutionPath     = Get-BoolArg "include-execution-path"
$includeCommandLine       = Get-BoolArg "include-command-line"
$includeUser              = Get-BoolArg "include-user"
$includeMetadataPublisher = Get-BoolArg "include-metadata-publisher"
$includeCpu               = Get-BoolArg "include-cpu"
$includeMemory            = Get-BoolArg "include-memory"
$includeDisk              = Get-BoolArg "include-disk"
$includeNetwork           = Get-BoolArg "include-network"
$includeGpu               = Get-BoolArg "include-gpu"
$includeThreads           = Get-BoolArg "include-threads"
$includeHandles           = Get-BoolArg "include-handles"

# ---- Highest-ROI addition flags ----
$includeLifecycle         = Get-BoolArg "include-lifecycle"
$includePriority          = Get-BoolArg "include-priority"
$includeMemoryDeep        = Get-BoolArg "include-memory-deep"
$includeDiskDeep          = Get-BoolArg "include-disk-deep"
$includeNetworkDeep       = Get-BoolArg "include-network-deep"
$includeWindow            = Get-BoolArg "include-window"
$includeSecurity          = Get-BoolArg "include-security"

# ---- Data-source flags (caller pre-computes from include-* flags) ----
$needsCim                 = Get-BoolArg "needs-cim"
$needsOwner               = Get-BoolArg "needs-owner"
$needsDisk                = Get-BoolArg "needs-disk"
$needsNetwork             = Get-BoolArg "needs-network"
$needsGpu                 = Get-BoolArg "needs-gpu"
$needsMetadataPublisher   = Get-BoolArg "needs-metadata-publisher"

# ---- Logging flag ----
$enableLogging            = Get-BoolArg "enable-logging"

# ---- Safety flag ----
$requireAdmin             = Get-BoolArg "require-admin"

function Write-Log {
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$LevelOrMessage,

        [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
        [string[]]$RemainingMessage
    )

    if (-not $enableLogging) {
        return
    }

    $knownLevels = @{
        info    = "Cyan"
        debug   = "DarkGray"
        warn    = "Yellow"
        warning = "Yellow"
        error   = "Red"
        success = "Green"
        trace   = "Gray"
    }

    $level = "info"
    $messageParts = @($LevelOrMessage) + $RemainingMessage

    $candidateLevel = $LevelOrMessage.ToLowerInvariant()

    if ($RemainingMessage.Count -gt 0 -and $knownLevels.ContainsKey($candidateLevel)) {
        $level = $candidateLevel
        $messageParts = $RemainingMessage
    }

    $message = ($messageParts -join " ")
    $displayLevel = $level.ToUpperInvariant()
    $color = $knownLevels[$level]

    Write-Host "[$(Get-Date -Format 'HH:mm:ss.fff')] [$displayLevel] $message" -ForegroundColor $color
}

function ConvertTo-SafeJsonString {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return $null
    }

    return ([string]$Value) -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ''
}

function Test-IsAdministrator {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($null -eq $identity) {
            return $false
        }

        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# ============================================================
# Main data collection
# ============================================================

$isAdministrator = Test-IsAdministrator

if ($requireAdmin -and -not $isAdministrator) {
    Write-Error "Get-ProcessRows.ps1 requires Administrator privileges when --require-admin is enabled." -ErrorAction Stop
    exit 1
}

if ($enableLogging) {
    if ($isAdministrator) {
        Write-Log info "Running with Administrator privileges."
    } else {
        Write-Log warn "Running without Administrator privileges; signature/hash fields may be incomplete."
    }
}

Write-Log "Starting process metrics collection..."

# Initialize result array
$processes = @()

try {
    # Get base process information
    Write-Log "Collecting base process information..."
    # Try with -IncludeUserName first (requires elevation), fall back if not available
    try {
        $baseProcesses = Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Select-Object `
            ProcessName,
            Id,
            Handles,
            WorkingSet,
            @{N='UserName';E={$_.UserName}},
            CPU,
            Threads,
            @{N='StartTime';E={try { $_.StartTime } catch { $null }}},
            @{N='PriorityClass';E={try { $_.PriorityClass.ToString() } catch { $null }}},
            @{N='PrivateMemorySize64';E={$_.PrivateMemorySize64}},
            @{N='VirtualMemorySize64';E={$_.VirtualMemorySize64}},
            @{N='Responding';E={try { $_.Responding } catch { $null }}},
            @{N='MainWindowTitle';E={try { $_.MainWindowTitle } catch { $null }}},
            @{N='MainWindowHandle';E={try { $_.MainWindowHandle } catch { 0 }}}
    } catch {
        Write-Log warn "Note: -IncludeUserName requires admin rights, collecting without usernames..."
        $baseProcesses = Get-Process -ErrorAction SilentlyContinue | Select-Object `
            ProcessName,
            Id,
            Handles,
            WorkingSet,
            @{N='UserName';E={$null}},
            CPU,
            Threads,
            @{N='StartTime';E={try { $_.StartTime } catch { $null }}},
            @{N='PriorityClass';E={try { $_.PriorityClass.ToString() } catch { $null }}},
            @{N='PrivateMemorySize64';E={$_.PrivateMemorySize64}},
            @{N='VirtualMemorySize64';E={$_.VirtualMemorySize64}},
            @{N='Responding';E={try { $_.Responding } catch { $null }}},
            @{N='MainWindowTitle';E={try { $_.MainWindowTitle } catch { $null }}},
            @{N='MainWindowHandle';E={try { $_.MainWindowHandle } catch { 0 }}}
    }

    # If CIM or other detailed data is needed, use CIM queries
    $cimProcesses = @()
    if ($needsCim -or $needsOwner -or $needsMetadataPublisher -or $includeLifecycle -or $includePriority -or $includeDiskDeep -or $includeSecurity) {
        Write-Log "Collecting CIM process data..."
        try {
            $cimProcesses = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | `
                Select-Object `
                ProcessId,
                ParentProcessId,
                Name,
                ExecutablePath,
                CommandLine,
                Priority,
                WorkingSetSize,
                @{N='ThreadCount';E={(Get-CimInstance Win32_Process -Filter "ProcessId=$($_.ProcessId)" -ErrorAction SilentlyContinue | Measure-Object -Property ThreadCount -Sum).Sum}}

        } catch {
            Write-Log warn "CIM query failed: $_"
        }
    }

    # Collect disk metrics if needed
    $diskMetrics = @{}
    if ($needsDisk) {
        Write-Log "Collecting disk I/O metrics..."
        try {
            $perfCounters = Get-Counter -Counter "\Process(*)\IO Read Bytes/sec", "\Process(*)\IO Write Bytes/sec" `
                -ErrorAction SilentlyContinue

            if ($perfCounters) {
                foreach ($sample in $perfCounters.CounterSamples) {
                    $processName = $sample.InstanceName
                    if (-not $diskMetrics[$processName]) {
                        $diskMetrics[$processName] = @{}
                    }
                    if ($sample.Path -match "IO Read") {
                        $diskMetrics[$processName]["Read"] = [double]$sample.CookedValue
                    } elseif ($sample.Path -match "IO Write") {
                        $diskMetrics[$processName]["Write"] = [double]$sample.CookedValue
                    }
                }
            }
        } catch {
            Write-Log warn "Disk metrics collection failed: $_"
        }
    }

    # Practical addition: cumulative per-process disk transfer counts from Win32_Process.
    # These directly back WindowsProcessRow.ReadTransferCount / WriteTransferCount.
    $diskTransferMetrics = @{}
    if ($needsDisk) {
        Write-Log "Collecting cumulative disk transfer counts..."
        try {
            Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
                $diskTransferMetrics[[int]$_.ProcessId] = @{
                    ReadTransferCount   = $_.ReadTransferCount
                    WriteTransferCount  = $_.WriteTransferCount
                    ReadOperationCount  = $_.ReadOperationCount
                    WriteOperationCount = $_.WriteOperationCount
                }
            }
        } catch {
            Write-Log warn "Disk transfer count collection failed: $_"
        }
    }


    # Highest-ROI addition: page fault activity by PID from performance counters.
    $pageFaultMetrics = @{}
    if ($includeMemoryDeep) {
        Write-Log "Collecting page fault metrics..."
        try
        {
            $pfCounters = Get-Counter -Counter "\Process(*)\Page Faults/sec", "\Process(*)\ID Process" -ErrorAction SilentlyContinue
            $pfByInstance = @{ }
            if ($pfCounters)
            {
                foreach ($sample in $pfCounters.CounterSamples)
                {
                    $instanceName = $sample.InstanceName
                    if ($instanceName -eq "_total" -or $instanceName -eq "idle")
                    {
                        continue
                    }
                    if (-not $pfByInstance[$instanceName])
                    {
                        $pfByInstance[$instanceName] = @{ }
                    }
                    if ($sample.Path -match "Page Faults")
                    {
                        $pfByInstance[$instanceName]["PageFaultsPerSecond"] = [double]$sample.CookedValue
                    }
                    elseif ($sample.Path -match "ID Process")
                    {
                        $pfByInstance[$instanceName]["Pid"] = [int]$sample.CookedValue
                    }
                }
                foreach ($entry in $pfByInstance.GetEnumerator())
                {
                    $counterPid = $entry.Value["Pid"]
                    if ($null -ne $counterPid -and $entry.Value.ContainsKey("PageFaultsPerSecond"))
                    {
                        $pageFaultMetrics[$counterPid] = [Math]::Round([double]$entry.Value["PageFaultsPerSecond"], 2)
                    }
                }
            }
        } catch { Write-Log warn "Page fault collection failed: $_" }
    }

    # Collect network metrics if needed
    $networkMetrics = @{}
    if ($needsNetwork) {
        Write-Log "Collecting network metrics..."
        try {
            # Get network connections per process
            $netConnections = @{}
            $tcpConnections = Get-NetTCPConnection -ErrorAction SilentlyContinue | Group-Object -Property OwningProcess
            foreach ($group in $tcpConnections) {
                $items = @($group.Group)
                $netConnections[$group.Name] = @{
                    TcpCount = $items.Count
                    EstablishedCount = @($items | Where-Object { $_.State -eq "Established" }).Count
                    ListeningCount = @($items | Where-Object { $_.State -eq "Listen" }).Count
                }
            }
            $networkMetrics = $netConnections
        } catch {
            Write-Log warn "Network metrics collection failed: $_"
        }
    }

    # Practical addition: sampled per-process CPU percent from performance counters.
    # Normalized by logical processor count so values are closer to Task Manager-style percent.
    $cpuPercentMetrics = @{}
    if ($includeCpu) {
        Write-Log "Collecting sampled CPU percent metrics..."
        try {
            $logicalProcessorCount = [Environment]::ProcessorCount
            if (-not $logicalProcessorCount -or $logicalProcessorCount -lt 1) {
                $logicalProcessorCount = 1
            }

            $cpuCounters = Get-Counter -Counter "\Process(*)\% Processor Time", "\Process(*)\ID Process" `
                -SampleInterval 1 `
                -MaxSamples 2 `
                -ErrorAction SilentlyContinue

            $counterByInstance = @{}
            if ($cpuCounters) {
                foreach ($sample in $cpuCounters.CounterSamples) {
                    $instanceName = $sample.InstanceName
                    if ($instanceName -eq "_total" -or $instanceName -eq "idle") {
                        continue
                    }

                    if (-not $counterByInstance[$instanceName]) {
                        $counterByInstance[$instanceName] = @{}
                    }

                    if ($sample.Path -match "% Processor Time") {
                        $counterByInstance[$instanceName]["CpuRaw"] = [double]$sample.CookedValue
                    } elseif ($sample.Path -match "ID Process") {
                        $counterByInstance[$instanceName]["Pid"] = [int]$sample.CookedValue
                    }
                }

                foreach ($entry in $counterByInstance.GetEnumerator()) {
                    $counterPid = $entry.Value["Pid"]
                    if ($null -ne $counterPid -and $entry.Value.ContainsKey("CpuRaw")) {
                        $cpuPercentMetrics[$counterPid] = [Math]::Round(([double]$entry.Value["CpuRaw"] / $logicalProcessorCount), 2)
                    }
                }
            }
        } catch {
            Write-Log warn "CPU percent collection failed: $_"
        }
    }

    # Collect GPU metrics if needed
    $gpuMetrics = @{}
    if ($needsGpu) {
        Write-Log "Collecting GPU metrics (note: GPU data collection is limited without DirectX/GPU drivers)..."
        # GPU metrics are extremely difficult to collect reliably without specific GPU drivers
        # Leaving this as a placeholder; proper implementation would require:
        # - DirectX 11+ API calls (not native PS)
        # - GPU vendor-specific tools (NVIDIA CUDA, AMD ROCm)
        # - DXDiag for Intel iGPU
        # For now, this remains unimplemented because it requires external libraries or COM interop
    }

    # Collect file version info if metadata/publisher flag is set
    $publisherCache = @{}
    if ($needsMetadataPublisher) {
        Write-Log "Collecting metadata/publisher information..."
    }

    # Highest-ROI addition: file trust/hash metadata.
    $securityCache = @{}

    # Build result objects
    Write-Log "Building result objects..."
    $pidToProcess = @{}
    foreach ($proc in $baseProcesses) {
        $pidToProcess[$proc.Id] = $proc
    }

    foreach ($pip in $baseProcesses) {
        $processId = $pip.Id
        $processName = $pip.ProcessName # ConvertTo-SafeJsonString

        # Find matching CIM process
        $cimProcess = $cimProcesses | Where-Object { $_.ProcessId -eq $processId } | Select-Object -First 1

        $row = @{}

        # Always include PID and Name
        $row["ProcessId"] = $processId
        $row["Name"] = $processName

        # Conditional fields based on include flags
        if ($includeParentPid -and $cimProcess) {
            $row["ParentProcessId"] = $cimProcess.ParentProcessId
        }

        if ($includeExecutionPath -and $cimProcess) {
            $row["ExecutablePath"] = $cimProcess.ExecutablePath # ConvertTo-SafeJsonString
        }

        if ($includeCommandLine -and $cimProcess) {
            $row["CommandLine"] = $cimProcess.CommandLine # ConvertTo-SafeJsonString
        }

        if ($includeUser -and $pip.UserName) {
            $row["User"] = $pip.UserName # ConvertTo-SafeJsonString
        }

        if ($includeThreads) {
            $row["ThreadCount"] = $pip.Threads.Count
        }

        if ($includeHandles) {
            $row["HandleCount"] = $pip.Handles
        }

        if ($includeMemory) {
            $row["WorkingSetMb"] = [Math]::Round($pip.WorkingSet / 1MB, 2)
        }

        if ($includeLifecycle) {
            if ($pip.StartTime) {
                $row["StartTime"] = $pip.StartTime.ToString("o")
                $row["UptimeSeconds"] = [Math]::Round(((Get-Date) - $pip.StartTime).TotalSeconds, 0)
            }
        }

        if ($includePriority -and $pip.PriorityClass) {
            $row["PriorityClass"] = $pip.PriorityClass
        }

        if ($includeMemoryDeep) {
            if ($null -ne $pip.PrivateMemorySize64) { $row["PrivateMemoryMb"] = [Math]::Round($pip.PrivateMemorySize64 / 1MB, 2) }
            if ($null -ne $pip.VirtualMemorySize64) { $row["VirtualMemoryMb"] = [Math]::Round($pip.VirtualMemorySize64 / 1MB, 2) }
            if ($pageFaultMetrics.ContainsKey($processId)) { $row["PageFaultCount"] = $pageFaultMetrics[$processId] }
        }

        if ($includeWindow) {
            $windowHandle = 0
            if ($null -ne $pip.MainWindowHandle) { $windowHandle = [Int64]$pip.MainWindowHandle }
            $windowTitle = $pip.MainWindowTitle # ConvertTo-SafeJsonString
            $row["HasVisibleWindow"] = ($windowHandle -ne 0 -and -not [string]::IsNullOrWhiteSpace($windowTitle))
            if (-not [string]::IsNullOrWhiteSpace($windowTitle)) { $row["WindowTitle"] = $windowTitle }
        }

        if ($includeCpu) {
            $row["CPU"] = [Math]::Round($pip.CPU, 2)
            # Practical addition: include sampled CpuPercent when the perf counter lookup found this PID.
            if ($cpuPercentMetrics.ContainsKey($processId)) {
                $row["CpuPercent"] = $cpuPercentMetrics[$processId]
            }
        }

        if ($includeDisk) {
            if ($diskMetrics[$processName]) {
                $read = if ($diskMetrics[$processName]["Read"]) { $diskMetrics[$processName]["Read"] } else { 0 }
                $write = if ($diskMetrics[$processName]["Write"]) { $diskMetrics[$processName]["Write"] } else { 0 }
                $row["DiskReadBytesPerSecond"] = [Math]::Round($read, 2)
                $row["DiskWriteBytesPerSecond"] = [Math]::Round($write, 2)
                $row["DiskTotalBytesPerSecond"] = [Math]::Round($read + $write, 2)
            }
            # Practical addition: cumulative transfer counts from Win32_Process.
            if ($diskTransferMetrics.ContainsKey($processId)) {
                $transfer = $diskTransferMetrics[$processId]
                if ($null -ne $transfer["ReadTransferCount"]) {
                    $row["ReadTransferCount"] = [UInt64]$transfer["ReadTransferCount"]
                }
                if ($null -ne $transfer["WriteTransferCount"]) {
                    $row["WriteTransferCount"] = [UInt64]$transfer["WriteTransferCount"]
                }
                if ($includeDiskDeep) {
                    if ($null -ne $transfer["ReadOperationCount"]) { $row["ReadOperationsCount"] = [UInt64]$transfer["ReadOperationCount"] }
                    if ($null -ne $transfer["WriteOperationCount"]) { $row["WriteOperationsCount"] = [UInt64]$transfer["WriteOperationCount"] }
                }
            }
        }

        if ($includeNetwork) {
            $networkProcessKey = [string]$processId
            if ($networkMetrics[$networkProcessKey]) {
                $tcpCount = if ($networkMetrics[$networkProcessKey]["TcpCount"]) { $networkMetrics[$networkProcessKey]["TcpCount"] } else { 0 }
                $row["TcpConnectionCount"] = $tcpCount
                if ($includeNetworkDeep) {
                    $row["EstablishedConnectionCount"] = if ($networkMetrics[$networkProcessKey]["EstablishedCount"]) { $networkMetrics[$networkProcessKey]["EstablishedCount"] } else { 0 }
                    $row["ListeningPortCount"] = if ($networkMetrics[$networkProcessKey]["ListeningCount"]) { $networkMetrics[$networkProcessKey]["ListeningCount"] } else { 0 }
                }
            }
            # NetworkReceiveBytesPerSecond, NetworkSendBytesPerSecond remain undefined:
            # Per-process network counters require ETW tracing or 3rd-party tools, not available via standard WMI/CIM
        }

        if ($includeGpu) {
            # GpuUsagePercent, GpuDedicatedMemoryMb, GpuSharedMemoryMb, GpuEngine remain undefined:
            # GPU metrics require DirectX API, GPU driver tools, or WinRT (not native PowerShell).
            # To implement: would need C#/COM interop or external GPU monitoring service.
        }


        if ($includeSecurity) {
            if ($cimProcess -and $cimProcess.ExecutablePath) {
                # Normalize path to lowercase for consistent caching (fixes case-sensitivity issues on Windows)
                $normalizedPath = $cimProcess.ExecutablePath.ToLowerInvariant()

                if (-not $securityCache.ContainsKey($normalizedPath)) {
                    $path = $cimProcess.ExecutablePath
                    $trustedRoots = @(
                        $env:WINDIR,
                        $env:ProgramFiles,
                        ${env:ProgramFiles(x86)},
                        $env:ProgramData
                    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

                    $securityCache[$normalizedPath] = @{
                        IsSigned           = $null
                        HasValidSignature  = $null
                        SignaturePublisher = $null
                        IsKnownPath        = $false
                        SHA256             = $null
                    }

                    try {
                        $fullPath = [System.IO.Path]::GetFullPath($path)
                        foreach ($root in $trustedRoots) {
                            $fullRoot = [System.IO.Path]::GetFullPath($root).TrimEnd('\') + '\'
                            if ($fullPath.StartsWith($fullRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                                $securityCache[$normalizedPath]["IsKnownPath"] = $true
                                break
                            }
                        }
                    } catch {}

                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop

                        $securityCache[$normalizedPath]["IsSigned"] = ($null -ne $sig.SignerCertificate)
                        $securityCache[$normalizedPath]["HasValidSignature"] = ($sig.Status -eq "Valid")

                        if ($sig.SignerCertificate) {
                            $securityCache[$normalizedPath]["SignaturePublisher"] =
                                $sig.SignerCertificate.GetNameInfo(
                                    [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
                                    $false
                                )
                        }
                    } catch {
                        # Always log signature failures (critical for debugging) - not conditional on enableLogging
                        if ($enableLogging) {
                            Write-Host "[security] signature failed for $path :: $( $_.Exception.Message )" -ForegroundColor Yellow
                        }

                        $securityCache[$normalizedPath]["IsSigned"] = $false
                        $securityCache[$normalizedPath]["HasValidSignature"] = $false
                    }

                    try {
                        $securityCache[$normalizedPath]["SHA256"] = Get-Sha256Hex -LiteralPath $path
                    } catch {
                        # Hash failures are high-signal when security collection is enabled.
                        if ($enableLogging) {
                            Write-Host "[security] hash failed for $path :: $( $_.Exception.Message )" -ForegroundColor Yellow
                        }
                    }
                }

                # Use normalized path for all lookups (prevents cache misses from case differences on Windows)
                $normalizedCimPath = $cimProcess.ExecutablePath.ToLowerInvariant()
                if ($securityCache.ContainsKey($normalizedCimPath)) {
                    $row["IsSigned"] = $securityCache[$normalizedCimPath]["IsSigned"]
                    $row["HasValidSignature"] = $securityCache[$normalizedCimPath]["HasValidSignature"]
                    $row["SignaturePublisher"] = $securityCache[$normalizedCimPath]["SignaturePublisher"]
                    $row["IsKnownPath"] = $securityCache[$normalizedCimPath]["IsKnownPath"]
                    $row["SHA256"] = $securityCache[$normalizedCimPath]["SHA256"]
                }
            }
        }

        if ($includeMetadataPublisher) {
            if ($cimProcess -and $cimProcess.ExecutablePath) {
                if (-not $publisherCache[$cimProcess.ExecutablePath]) {
                    try {
                        $fileInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($cimProcess.ExecutablePath)
                        $companyName = if ($fileInfo.CompanyName) { $fileInfo.CompanyName } else { $null }
                        $publisherCache[$cimProcess.ExecutablePath] = $companyName
                    } catch {
                        $publisherCache[$cimProcess.ExecutablePath] = $null
                    }
                }
                if ($publisherCache[$cimProcess.ExecutablePath]) {
                    $row["MetadataPublisher"] = $publisherCache[$cimProcess.ExecutablePath]
                }
            }
        }

        # Convert hashtable to PSCustomObject and add to results
        $processes += [PSCustomObject]$row
    }

    Write-Log success "Collection complete. Outputting $($processes.Count) processes as JSON..."

} catch {
    Write-Log error "Fatal error during collection: $_"
    Write-Error "Collection failed: $_" -ErrorAction Stop
}

# Output as JSON
$processes | ConvertTo-Json -Depth 10 -Compress
Write-Log "JSON output complete."
