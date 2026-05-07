import {type BehaviorTag, type ProcessDomain, ProcessState, type Vitality} from "../constants/enums.js";

export interface ProcessIdentitySnapshot {
    pid: number;
    parentPid?: number | null;
    executableName: string;
    executionPath?: string | null;
    commandLine?: string | null;
    user?: string | null;
    state?: ProcessState;
}

export interface ProcessTrustSignals {
    score?: number;

    file?: {
        sha256?: string | null;
    };

    path?: {
        known?: boolean;
        value?: string | null;
    };

    signature?: {
        signed?: boolean;
        valid?: boolean;
        publisher?: string | null;
    };

    metadata?: {
        publisher?: string | null;
    };

    reasons?: string[];
}

export interface ProcessLifecycleSnapshot {
    startTime?: string | null;
    uptimeSeconds?: number;
    priorityClass?: string | null;
}

export interface ProcessResourceSnapshot {
    cpuSeconds: number;

    memory: {
        currentMb: number;
        workingSetMb?: number;
        privateMemoryMb?: number;
        virtualMemoryMb?: number;
    };

    threads: number;
    handles: number;

    gpu: {
        usagePercent: number;
        dedicatedMemoryMb?: number;
        sharedMemoryMb?: number;
        engine?: string;
    };

    disk: {
        readBytes: number;
        writeBytes: number;
    };
}

export interface ProcessTelemetrySnapshot {
    cpuPercent: number;

    memoryMb: number;
    threads: number;
    handles: number;

    disk: {
        readBytesPerSecond: number;
        writeBytesPerSecond: number;
        totalBytesPerSecond: number;
    };

    network: {
        receiveBytesPerSecond: number;
        sendBytesPerSecond: number;
        totalBytesPerSecond: number;
        connectionCount: number;
    };

    gpu: {
        usagePercent: number;
        dedicatedMemoryMb?: number;
        sharedMemoryMb?: number;
        engine?: string;
    };
}

export interface ProcessWindowSnapshot {
    hasVisibleWindow?: boolean;
    title?: string | null;
}

export interface ProcessNetworkSnapshot {
    connectionCount: number;
    tcpConnectionCount?: number;
    listeningPortCount?: number;
    establishedConnectionCount?: number;
}

export interface ProcessIoSnapshot {
    readOperationsCount?: number;
    writeOperationsCount?: number;
}

export interface ProcessClassification {
    vitality: Vitality;
    domain: ProcessDomain;
    activeFlags: BehaviorTag[];
}
