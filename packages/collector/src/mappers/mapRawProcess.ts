import {
    DOMAIN, PROCESS_STATE,
    VITALITY, ProcessTrustSignals, ActiveProcessSnapshot, emptyProcessSnapshot,
} from '@task-sentinel/shared';
import type {RawProcess} from '../adapters/RawProcess.js';

function clamp(value: number, min: number, max: number): number {
    return Math.max(min, Math.min(max, value));
}


function calculateTrustScore(trust: ProcessTrustSignals): number {
    let score = 50;

    if (trust.signature?.signed === true) {
        score += 15;

        if (trust.signature.valid === true) score += 20;
        else if (trust.signature.valid === false) score -= 25;
    } else if (trust.signature?.signed === false) {
        score -= 25;
    }

    if (trust.path?.known === true) score += 15;
    else if (trust.path?.known === false) score -= 10;

    if (trust.file?.sha256) score += 5;

    if (trust.metadata?.publisher && !trust.signature?.publisher) {
        score += 0; // reason only, not trust
    }

    return clamp(score, 0, 100);
}


function buildTrustReasons(raw: RawProcess): string[] {
    const trust = raw.trust;
    const reasons: string[] = [];

    if (!trust) {
        reasons.push("No trust data was collected.");
        return reasons;
    }

    if (trust.isSigned === true) {
        reasons.push("Executable is digitally signed.");
    } else if (trust.isSigned === false) {
        reasons.push("Executable is not digitally signed.");
    }

    if (trust.hasValidSignature === true) {
        reasons.push("Digital signature is valid.");
    } else if (trust.hasValidSignature === false) {
        reasons.push("Digital signature is invalid or could not be verified.");
    }

    if (trust.isKnownPath === true) {
        reasons.push("Executable path is recognized.");
    } else if (trust.isKnownPath === false) {
        reasons.push("Executable path is not recognized.");
    }

    if (trust.signaturePublisher) {
        reasons.push(`Signature publisher: ${trust.signaturePublisher}.`);
    }

    if (trust.metadataPublisher && trust.metadataPublisher !== trust.signaturePublisher) {
        reasons.push(`Metadata publisher: ${trust.metadataPublisher}.`);
    }

    if (trust.sha256) {
        reasons.push("SHA-256 hash is available.");
    }

    return reasons;
}

function mapRawProcessTrust(raw: RawProcess): ProcessTrustSignals | undefined {
    const trust = raw.trust;

    if (!trust && !raw.executionPath) {
        return undefined;
    }

    const signals: ProcessTrustSignals = {
        file: {
            sha256: trust?.sha256,
        },

        path: {
            known: trust?.isKnownPath,
            value: raw.executionPath,
        },

        signature: {
            signed: trust?.isSigned,
            valid: trust?.hasValidSignature,
            publisher: trust?.signaturePublisher,
        },

        metadata: {
            publisher: trust?.metadataPublisher,
        },

        reasons: buildTrustReasons(raw),
    };

    signals.score = calculateTrustScore(signals);

    return signals;
}

export function mapRawProcessToActiveSnapshot(raw: RawProcess, observedAtEpochMs = Date.now()): ActiveProcessSnapshot {
    return {
        observedAtEpochMs,

        classification: {
            vitality: VITALITY.USER_LAND,
            domain: DOMAIN.UNKNOWN,
            activeFlags: []
        },
        identity: {
            pid: raw.pid,
            parentPid: raw.parentPid,
            executableName: raw.executableName,
            executionPath: raw.executionPath,
            commandLine: raw.commandLine,
            user: raw.user,
            state: raw.state ?? PROCESS_STATE.UNKNOWN,
        },

        lifecycle: raw.lifecycle
            ? {
                startTime: raw.lifecycle.startTime,
                uptimeSeconds: raw.lifecycle.uptimeSeconds,
                priorityClass: raw.lifecycle.priorityClass,
            }
            : undefined,

        resources: {
            cpuSeconds: raw.counters.cpuSeconds,

            memory: {
                currentMb: raw.instant.memoryMb,
                workingSetMb: raw.memory?.workingSetMb,
                privateMemoryMb: raw.memory?.privateMemoryMb,
                virtualMemoryMb: raw.memory?.virtualMemoryMb,
            },

            threads: raw.instant.threads,
            handles: raw.instant.handles,

            gpu: {
                usagePercent: raw.instant.gpuUsagePercent,
                dedicatedMemoryMb: raw.instant.gpuDedicatedMemoryMb,
                sharedMemoryMb: raw.instant.gpuSharedMemoryMb,
                engine: raw.instant.gpuEngine,
            },

            disk: {
                readBytes: raw.counters.ioReadBytes,
                writeBytes: raw.counters.ioWriteBytes,
            },
        },

        telemetry: raw.telemetry
            ? {
                cpuPercent: raw.telemetry.cpuPercent,

                memoryMb: raw.telemetry.memoryMb,
                threads: raw.telemetry.threads,
                handles: raw.telemetry.handles,

                disk: {
                    readBytesPerSecond: raw.telemetry.diskReadBytesPerSecond,
                    writeBytesPerSecond: raw.telemetry.diskWriteBytesPerSecond,
                    totalBytesPerSecond: raw.telemetry.diskTotalBytesPerSecond,
                },

                network: {
                    receiveBytesPerSecond: raw.telemetry.networkReceiveBytesPerSecond,
                    sendBytesPerSecond: raw.telemetry.networkSendBytesPerSecond,
                    totalBytesPerSecond: raw.telemetry.networkTotalBytesPerSecond,
                    connectionCount: raw.telemetry.networkConnectionCount,
                },

                gpu: {
                    usagePercent: raw.telemetry.gpuUsagePercent,
                    dedicatedMemoryMb: raw.telemetry.gpuDedicatedMemoryMb,
                    sharedMemoryMb: raw.telemetry.gpuSharedMemoryMb,
                    engine: raw.telemetry.gpuEngine,
                },
            }
            : emptyProcessSnapshot.select("telemetry"),

        trust: mapRawProcessTrust(raw),

        window: raw.window
            ? {
                hasVisibleWindow: raw.window.hasVisibleWindow,
                title: raw.window.title,
            }
            : undefined,

        network: {
            connectionCount:
                raw.network?.tcpConnectionCount ??
                raw.instant.networkConnectionCount ??
                raw.telemetry?.networkConnectionCount ??
                0,

            tcpConnectionCount: raw.network?.tcpConnectionCount,
            listeningPortCount: raw.network?.listeningPortCount,
            establishedConnectionCount: raw.network?.establishedConnectionCount,
        },

        io: raw.ioOperations
            ? {
                readOperationsCount: raw.ioOperations.readOperationsCount,
                writeOperationsCount: raw.ioOperations.writeOperationsCount,
            }
            : undefined,
    };
}

