import {ProcessAdapter, ProcessCollectionProfile} from "../types.js";
import {FULL_PROFILE} from "./constants.js";
import {WindowsProcessAdapter} from "./windows/WindowsProcessAdapter.js";
import {osSystem} from "../utils.js";
import {RawProcess, RawProcessTelemetry} from "./RawProcess.js";
import {WindowsPrivilegeValidator} from "./windows/WindowsPrivilegeValidator.js";
import {OSPrivilegeValidator} from "./osValidator.js";


function byPid(processes: RawProcess[]): Map<number, RawProcess> {
    return new Map(processes.map((process) => [process.pid, process]));
}


function buildTelemetry(
    before: RawProcess | undefined,
    after: RawProcess,
    elapsedSeconds: number,
    logicalCpuCount: number,
    profile: ProcessCollectionProfile = FULL_PROFILE,
): RawProcessTelemetry {
    const safeElapsedSeconds = elapsedSeconds > 0 ? elapsedSeconds : 1;
    const safeLogicalCpuCount = logicalCpuCount > 0 ? logicalCpuCount : 1;

    const cpuDeltaSeconds = delta(
        before?.counters.cpuSeconds,
        after.counters.cpuSeconds,
    );

    const readDeltaBytes = delta(
        before?.counters.ioReadBytes,
        after.counters.ioReadBytes,
    );

    const writeDeltaBytes = delta(
        before?.counters.ioWriteBytes,
        after.counters.ioWriteBytes,
    );

    const calculatedCpuPercent =
        (cpuDeltaSeconds / safeElapsedSeconds / safeLogicalCpuCount) * 100;

    return {
        cpuPercent: profile.includeCpu
            ? after.telemetry?.cpuPercent ?? calculatedCpuPercent
            : 0,

        memoryMb: profile.includeMemory ? after.instant.memoryMb : 0,

        diskReadBytesPerSecond: profile.includeDisk
            ? after.telemetry?.diskReadBytesPerSecond ??
            readDeltaBytes / safeElapsedSeconds
            : 0,

        diskWriteBytesPerSecond: profile.includeDisk
            ? after.telemetry?.diskWriteBytesPerSecond ??
            writeDeltaBytes / safeElapsedSeconds
            : 0,

        diskTotalBytesPerSecond: profile.includeDisk
            ? after.telemetry?.diskTotalBytesPerSecond ?? 0
            : 0,


        networkReceiveBytesPerSecond: profile.includeNetwork
            ? after.telemetry?.networkReceiveBytesPerSecond ?? 0
            : 0,

        networkSendBytesPerSecond: profile.includeNetwork
            ? after.telemetry?.networkSendBytesPerSecond ?? 0
            : 0,

        networkTotalBytesPerSecond: profile.includeNetwork
            ? after.telemetry?.networkTotalBytesPerSecond ?? 0
            : 0,

        networkConnectionCount: profile.includeNetwork
            ? after.telemetry?.networkConnectionCount ??
            after.instant.networkConnectionCount
            : 0,

        gpuUsagePercent: profile.includeGpu
            ? after.telemetry?.gpuUsagePercent ?? after.instant.gpuUsagePercent
            : 0,

        gpuDedicatedMemoryMb: profile.includeGpu
            ? after.telemetry?.gpuDedicatedMemoryMb ?? after.instant.gpuDedicatedMemoryMb
            : undefined,

        gpuSharedMemoryMb: profile.includeGpu
            ? after.telemetry?.gpuSharedMemoryMb ?? after.instant.gpuSharedMemoryMb
            : undefined,

        gpuEngine: profile.includeGpu
            ? after.telemetry?.gpuEngine ?? after.instant.gpuEngine
            : undefined,

        threads: profile.includeThreads
            ? after.telemetry?.threads ?? after.instant.threads
            : 0,

        handles: profile.includeHandles
            ? after.telemetry?.handles ?? after.instant.handles
            : 0,
    };
}

function delta(beforeValue: number | undefined, afterValue: number | undefined,): number {
    if (afterValue === undefined) return 0;
    if (beforeValue === undefined) return 0;

    return Math.max(0, afterValue - beforeValue);
}


export async function initAccessPrivilegeValidator(): Promise<OSPrivilegeValidator<any>> {
    switch (osSystem) {
        case "linux":
        case "macos":
        case "android":
        case "unknown":
        case "windows": {
            return new WindowsPrivilegeValidator();
        }
    }
}

/*export function evalProcessTrustSignals(rawProcess: RawProcess) {
    return new DefaultProcessTrustResolver(getDeps(), {
        includeHash: true,
        includeSignature: true,
        includeKnownPath: true,
    }).resolve(rawProcess)
}*/

export function enrichWithTelemetry(
    previous: RawProcess[],
    current: RawProcess[],
    elapsedSeconds: number,
    logicalCpuCount: number,
    profile: ProcessCollectionProfile = FULL_PROFILE,
): RawProcess[] {
    const previousByPid = byPid(previous);

    return current.map((process) => ({
        ...process,
        telemetry: buildTelemetry(
            previousByPid.get(process.pid),
            process,
            elapsedSeconds,
            logicalCpuCount,
            profile,
        ),
    }));
}

export function evalOSAdapter(): ProcessAdapter {
    // Detects the OS and return different adapters.
    switch (osSystem) {
        /*case "android": return undefined;*/
        /*case "macos": return undefined;*/
        /*case "linux": return undefined;*/
        case "windows": // all other cases default to windows
        default:
            return new WindowsProcessAdapter();
    }
}