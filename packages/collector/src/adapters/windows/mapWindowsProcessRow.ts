import {RawProcess} from "../RawProcess.js";
import {WindowsProcessRow} from "./types/WindowsProcessRow.js";

const n = (value: number | undefined, fallback = 0): number => value ?? fallback;
const s = (value: string | undefined): string | undefined => value ?? undefined;

export function mapWindowsProcessRow(row: WindowsProcessRow): RawProcess {
    const pid = n(row.ProcessId);
    const executableName = row.Name ?? row.ExecutablePath?.split(/[\\/]/).pop() ?? "unknown";

    const workingSetMb = n(row.WorkingSetMb);
    const threadCount = n(row.ThreadCount);
    const handleCount = n(row.HandleCount);

    const tcpConnectionCount = n(row.TcpConnectionCount);
    const listeningPortCount = n(row.ListeningPortCount);
    const establishedConnectionCount = n(row.EstablishedConnectionCount);

    const networkConnectionCount = row.TcpConnectionCount ?? listeningPortCount + establishedConnectionCount;

    const diskReadBytesPerSecond = n(row.DiskReadBytesPerSecond);
    const diskWriteBytesPerSecond = n(row.DiskWriteBytesPerSecond);
    const diskTotalBytesPerSecond = row.DiskTotalBytesPerSecond ?? diskReadBytesPerSecond + diskWriteBytesPerSecond;

    return {
        pid,
        parentPid: row.ParentProcessId ?? undefined,
        executableName,
        executionPath: s(row.ExecutablePath),
        commandLine: s(row.CommandLine),
        user: s(row.User),

        counters: {
            cpuSeconds: n(row.CPU),
            ioReadBytes: n(row.ReadTransferCount),
            ioWriteBytes: n(row.WriteTransferCount),
        },

        instant: {
            memoryMb: workingSetMb,
            threads: threadCount,
            handles: handleCount,
            networkConnectionCount,
            gpuUsagePercent: 0,
        },

        telemetry: {
            diskReadBytesPerSecond,
            diskWriteBytesPerSecond,
            diskTotalBytesPerSecond,

            networkReceiveBytesPerSecond: 0,
            networkSendBytesPerSecond: 0,
            networkConnectionCount,
            networkTotalBytesPerSecond: 0,

            gpuUsagePercent: 0,

            cpuPercent: n(row.CpuPercent),
            memoryMb: workingSetMb,
            threads: threadCount,
            handles: handleCount,
        },

        trust: {
            metadataPublisher: s(row.MetadataPublisher),
            signaturePublisher: s(row.SignaturePublisher),
            sha256: s(row.SHA256),
            isSigned: row.IsSigned,
            hasValidSignature: row.HasValidSignature,
            isKnownPath: row.IsKnownPath,
        },

        memory: {
            workingSetMb,
            privateMemoryMb: row.PrivateMemoryMb,
            virtualMemoryMb: row.VirtualMemoryMb,
        },

        window: {
            hasVisibleWindow: row.HasVisibleWindow,
            title: s(row.WindowTitle),
        },

        lifecycle: {
            startTime: s(row.StartTime),
            uptimeSeconds: row.UptimeSeconds,
            priorityClass: s(row.PriorityClass),
        },

        ioOperations: {
            readOperationsCount: row.ReadOperationsCount,
            writeOperationsCount: row.WriteOperationsCount,
        },

        network: {
            tcpConnectionCount,
            listeningPortCount,
            establishedConnectionCount,
        },
    };
}