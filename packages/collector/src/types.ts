import {SnapshotProjection} from "./projectors/projectSnapshot.js";
import {RawProcess} from "./adapters/RawProcess.js";

export interface ProcessCollectorOptions {
    /**
     * Time window (in milliseconds) between two process samples used to
     * calculate delta-based telemetry such as CPU usage and read/write rates.
     *
     * Example:
     * - 1000 = compare snapshots taken 1 second apart
     *
     * Lower values:
     * - faster refresh
     * - more reactive readings
     * - potentially noisier metrics
     *
     * Higher values:
     * - smoother averages
     * - less CPU overhead from scanning
     * - slower reaction time
     *
     * In Task Sentinel, the collector uses two samples and elapsed time to
     * enrich raw counters into live telemetry. :contentReference[oaicite:0]{index=0}
     */
    sampleWindowMs?: number;

    /**
     * Number of logical CPU cores/threads available on the system.
     *
     * Used to normalize total CPU consumption into a percentage so a process
     * can be measured consistently across different hardware.
     *
     * Example:
     * - 8 logical CPUs = 8 schedulable threads
     *
     * If omitted, this can be auto-detected from the host machine.
     */
    logicalCpuCount?: number;

    /**
     * Selects which data collection preset the adapter should use.
     *
     * Controls how much process information is gathered and how expensive
     * the scan becomes.
     *
     * Typical profiles:
     * - LIGHT_SCAN     : minimal fields, lowest overhead
     * - STANDARD_SCAN : balanced telemetry
     * - FULL_PROFILE  : maximum available process detail
     *
     * Earlier architecture notes describe profile-based collection and scan
     * presets for performance-sensitive monitoring.
     */
    profile?: ProcessCollectionProfile;

    /**
     * Optional output shaping / field projection for ActiveProcessSnapshot.
     *
     * Allows callers to include, hide, or trim properties depending on use case.
     *
     * Useful for:
     * - lightweight dashboards
     * - CLI summaries
     * - privacy-sensitive output
     * - performance-focused views
     *
     * Example:
     * - omit commandLine
     * - omit trust signals
     * - include telemetry only
     */
    projection?: SnapshotProjection;
}

/**
 * | `ScriptSection` | Affects                                                                                                                                                                         |
 * | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
 * | `cim`           | Core process identity: `pid`, `parentPid`, `executableName`, `executionPath`, `commandLine`, maybe `state`                                                                      |
 * | `owner`         | `user`                                                                                                                                                                          |
 * | `metadata`      | `trust.metadataPublisher`                                                                                                                                                       |
 * | `signature`     | `trust.signaturePublisher`, `trust.isSigned`, `trust.hasValidSignature`                                                                                                         |
 * | `hash`          | `trust.sha256`                                                                                                                                                                  |
 * | `trust`         | `trust.isKnownPath`, or a combined trust pass if you want one section to populate metadata, signature, hash, and path trust                                                     |
 * | `window`        | `window.hasVisibleWindow`, `window.title`                                                                                                                                       |
 * | `lifecycle`     | `lifecycle.startTime`, `lifecycle.uptimeSeconds`, `lifecycle.priorityClass`                                                                                                     |
 * | `network`       | `network.tcpConnectionCount`, `network.listeningPortCount`, `network.establishedConnectionCount`, plus `instant.networkConnectionCount` and telemetry network totals if sampled |
 * | `gpu`           | `instant.gpuUsagePercent`, `instant.gpuDedicatedMemoryMb`, `instant.gpuSharedMemoryMb`, `instant.gpuEngine`, and matching `telemetry.gpu*` fields                               |
 * | `disk`          | `telemetry.diskReadBytesPerSecond`, `telemetry.diskWriteBytesPerSecond`, `telemetry.diskTotalBytesPerSecond`                                                                    |
 * | `io`            | `ioOperations.readOperationsCount`, `ioOperations.writeOperationsCount`, plus `counters.ioReadBytes`, `counters.ioWriteBytes`                                                   |
 * | `cpu`           | `counters.cpuSeconds`, `telemetry.cpuPercent`                                                                                                                                   |
 * | `memory`        | `memory.workingSetMb`, `memory.privateMemoryMb`, `memory.virtualMemoryMb`, plus `instant.memoryMb` and `telemetry.memoryMb`                                                     |
 * | `threads`       | `instant.threads`, `telemetry.threads`                                                                                                                                          |
 * | `handles`       | `instant.handles`, `telemetry.handles`                                                                                                                                          |
 * */
export type ScriptSection =
    | 'parent-pid'
    | 'execution-path'
    | 'command-line'
    | 'user'
    | 'cim'
    | 'owner'
    | 'metadata-publisher'
    | 'cpu'
    | 'memory'
    | 'disk'
    | 'network'
    | 'gpu'
    | 'threads'
    | 'handles'
    | 'lifecycle'
    | 'priority'
    | 'memory-deep'
    | 'disk-deep'
    | 'network-deep'
    | 'window'
    | 'security';

export interface ProcessCollectionProfile {
    includeParentPid?: boolean;
    includeExecutionPath?: boolean;
    includeCommandLine?: boolean;
    includeUser?: boolean;
    includeMetadataPublisher?: boolean;

    includeCpu?: boolean;
    includeMemory?: boolean;
    includeDisk?: boolean;
    includeNetwork?: boolean;
    includeGpu?: boolean;
    includeThreads?: boolean;
    includeHandles?: boolean;

    includeLifecycle?: boolean;
    includePriority?: boolean;
    includeMemoryDeep?: boolean;
    includeDiskDeep?: boolean;
    includeNetworkDeep?: boolean;
    includeWindow?: boolean;
    includeSecurity?: boolean;

    needsCim?: boolean;
    needsOwner?: boolean;
    needsDisk?: boolean;
    needsNetwork?: boolean;
    needsGpu?: boolean;
    needsMetadataPublisher?: boolean;
}

export interface ProcessAdapter {
    listProcesses(approval?: ScriptSection[], profile?: ProcessCollectionProfile): Promise<RawProcess[]>;
}