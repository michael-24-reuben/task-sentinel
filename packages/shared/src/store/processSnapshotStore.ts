import {ActiveProcessSnapshot} from "../types/snapshot.js";
import {ProcessDomain, ProcessState, Vitality} from "../constants/enums.js";

/**
 * A class containing a default "zeroed" state of ActiveProcessSnapshot.
 * Includes a selection utility for deep-path lookups.
 */
export class ProcessSnapshotStore {
    /**
     * Returns a fresh "No Value" object for ActiveProcessSnapshot
     */
    get default(): ActiveProcessSnapshot {
        return {
            observedAtEpochMs: 0,
            identity: {
                pid: 0,
                parentPid: 0,
                executableName: "",
                executionPath: "",
                commandLine: "",
                user: "",
                state: "UNKNOWN" as ProcessState
            },
            lifecycle: {
                startTime: "",
                uptimeSeconds: 0,
                priorityClass: ""
            },
            resources: {
                cpuSeconds: 0,
                memory: {
                    currentMb: 0,
                    workingSetMb: 0,
                    privateMemoryMb: 0,
                    virtualMemoryMb: 0
                },
                threads: 0,
                handles: 0,
                gpu: {
                    usagePercent: 0,
                    dedicatedMemoryMb: 0,
                    sharedMemoryMb: 0,
                    engine: ""
                },
                disk: {
                    readBytes: 0,
                    writeBytes: 0
                }
            },
            telemetry: {
                cpuPercent: 0,
                memoryMb: 0,
                threads: 0,
                handles: 0,
                disk: {
                    readBytesPerSecond: 0,
                    writeBytesPerSecond: 0,
                    totalBytesPerSecond: 0
                },
                network: {
                    receiveBytesPerSecond: 0,
                    sendBytesPerSecond: 0,
                    totalBytesPerSecond: 0,
                    connectionCount: 0
                },
                gpu: {
                    usagePercent: 0,
                    dedicatedMemoryMb: 0,
                    sharedMemoryMb: 0,
                    engine: ""
                }
            },
            trust: {
                score: 0,
                file: {sha256: ""},
                path: {known: false, value: ""},
                signature: {signed: false, valid: false, publisher: ""},
                metadata: {publisher: ""},
                reasons: []
            },
            window: {
                hasVisibleWindow: false,
                title: ""
            },
            network: {
                connectionCount: 0,
                tcpConnectionCount: 0,
                listeningPortCount: 0,
                establishedConnectionCount: 0
            },
            io: {
                readOperationsCount: 0,
                writeOperationsCount: 0
            },
            classification: {
                vitality: "USER_LAND" as Vitality,
                domain: "UNKNOWN" as ProcessDomain,
                activeFlags: []
            }
        };
    }

    /**
     * Look up a nested value using a dot-notated path.
     * @param path Example: "identity.executableName" or "resources.memory.currentMb"
     * @param source The snapshot object to search. Defaults to the "zero" object.
     */
    public select(path: string, source: any = this.default): any {
        if (path === "." || !path) return source;

        return path.split('.').reduce((acc, part) => {
            return acc && acc[part] !== undefined ? acc[part] : undefined;
        }, source);
    }
}

export const emptyProcessSnapshot = new ProcessSnapshotStore();
