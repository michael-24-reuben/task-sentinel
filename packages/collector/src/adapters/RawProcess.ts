import {ProcessState} from "@task-sentinel/shared";

export interface RawProcessIdentity {
    pid: number;
    parentPid?: number | null;
    executableName: string;
    executionPath?: string | null;
    commandLine?: string | null;
    user?: string | null;
    state?: ProcessState;
}

export interface RawProcessTrust { // -> ProcessTrustSignals
    metadataPublisher?: string | null;
    signaturePublisher?: string | null;
    sha256?: string | null;
    isSigned?: boolean;
    hasValidSignature?: boolean;
    isKnownPath?: boolean;
}

export interface RawProcessWindow {
    hasVisibleWindow?: boolean;
    title?: string | null;
}

export interface RawProcessLifecycle {
    startTime?: string | null;
    uptimeSeconds?: number;
    priorityClass?: string | null;
}

export interface RawProcessNetwork {
    tcpConnectionCount?: number;
    listeningPortCount?: number;
    establishedConnectionCount?: number;
}

export interface RawProcessMemory {
    workingSetMb: number;
    privateMemoryMb?: number;
    virtualMemoryMb?: number;
}

export interface RawProcessIoOperations {
    readOperationsCount?: number;
    writeOperationsCount?: number;
}

export interface RawProcessCounters {
    cpuSeconds: number;
    ioReadBytes: number;
    ioWriteBytes: number;
}

export interface RawProcessInstantMetrics {
    memoryMb: number;
    threads: number;
    handles: number;
    networkConnectionCount: number;
    gpuUsagePercent: number;
    gpuDedicatedMemoryMb?: number;
    gpuSharedMemoryMb?: number;
    gpuEngine?: string;
}

export interface RawProcessTelemetry {
    diskReadBytesPerSecond: number;
    diskWriteBytesPerSecond: number;
    diskTotalBytesPerSecond: number;

    networkReceiveBytesPerSecond: number;
    networkSendBytesPerSecond: number;
    networkConnectionCount: number;
    networkTotalBytesPerSecond: number;

    gpuUsagePercent: number;
    gpuDedicatedMemoryMb?: number;
    gpuSharedMemoryMb?: number;
    gpuEngine?: string;

    cpuPercent: number;
    memoryMb: number;
    threads: number;
    handles: number;
}

export interface RawProcess extends RawProcessIdentity {
    counters: RawProcessCounters;
    instant: RawProcessInstantMetrics;
    telemetry?: RawProcessTelemetry;

    trust?: RawProcessTrust;
    memory?: RawProcessMemory;
    window?: RawProcessWindow;
    lifecycle?: RawProcessLifecycle;
    ioOperations?: RawProcessIoOperations;
    network?: RawProcessNetwork;
}