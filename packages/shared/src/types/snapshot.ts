import {
    ProcessClassification,
    ProcessIdentitySnapshot,
    ProcessIoSnapshot,
    ProcessLifecycleSnapshot,
    ProcessNetworkSnapshot,
    ProcessResourceSnapshot,
    ProcessTelemetrySnapshot,
    ProcessTrustSignals,
    ProcessWindowSnapshot
} from "./process.js";

export interface ActiveProcessSnapshot {
    observedAtEpochMs: number;

    identity: ProcessIdentitySnapshot;
    lifecycle?: ProcessLifecycleSnapshot;
    resources: ProcessResourceSnapshot;
    telemetry: ProcessTelemetrySnapshot;
    trust?: ProcessTrustSignals;
    window?: ProcessWindowSnapshot;
    network?: ProcessNetworkSnapshot;
    io?: ProcessIoSnapshot;
    classification: ProcessClassification;
}