import {PolicyEvaluationBase} from "./types.js";
import {
    ActiveProcessSnapshot,
    BehaviorTag,
    ProcessEvent,
    ProcessIoSnapshot,
    ProcessLifecycleSnapshot,
    ProcessNetworkSnapshot,
    ProcessResourceSnapshot,
    ProcessTelemetrySnapshot,
    ProcessTrustSignals,
    ProcessWindowSnapshot
} from "@task-sentinel/shared";

export interface LightPolicyProcess {
    observedAtEpochMs: number;

    identity: Pick<
        ActiveProcessSnapshot['identity'],
        'pid' | 'executableName' | 'state'
    >;

    telemetry: Pick<
        ProcessTelemetrySnapshot,
        'cpuPercent' | 'memoryMb' | 'threads' | 'handles'
    >;

    classification: {
        activeFlags: BehaviorTag[];
    };
}

export type LightPolicyEvaluation = PolicyEvaluationBase<'LIGHT', LightPolicyProcess>;


export interface StandardPolicyProcess {
    observedAtEpochMs: number;

    identity: Pick<
        ActiveProcessSnapshot['identity'],
        | 'pid'
        | 'parentPid'
        | 'executableName'
        | 'executionPath'
        | 'commandLine'
        | 'state'
    >;

    resources: Pick<
        ProcessResourceSnapshot,
        'cpuSeconds' | 'memory' | 'threads' | 'handles' | 'disk'
    >;

    telemetry: Omit<ProcessTelemetrySnapshot, 'gpu'>;

    lifecycle?: Pick<
        ProcessLifecycleSnapshot,
        'startTime' | 'uptimeSeconds'
    >;

    window?: ProcessWindowSnapshot;

    classification: ActiveProcessSnapshot['classification'];
}

export type StandardPolicyEvaluation = PolicyEvaluationBase<'STANDARD', StandardPolicyProcess>;


export interface SurveillancePolicyProcess extends Omit<StandardPolicyProcess, 'identity'> {
    identity: Pick<
        ActiveProcessSnapshot['identity'],
        | 'pid'
        | 'parentPid'
        | 'executableName'
        | 'executionPath'
        | 'commandLine'
        | 'state'
        | 'user'
    >;

    trust?: ProcessTrustSignals;
    network?: ProcessNetworkSnapshot;
}

export interface SurveillancePolicyEvidence {
    suspiciousFlags: BehaviorTag[];
    trustReasons: string[];
    policyNotes: string[];
}

export type SurveillancePolicyEvaluation = PolicyEvaluationBase<'SURVEILLANCE', SurveillancePolicyProcess> & {
    evidence: SurveillancePolicyEvidence;
};


export interface TelemetryHistoryEntry {
    observedAtEpochMs: number;
    telemetry: ProcessTelemetrySnapshot;
    resources: ProcessResourceSnapshot;
    activeFlags: BehaviorTag[];
    events: ProcessEvent[];
}

export interface FullPolicyEvidence {
    telemetryHistory: TelemetryHistoryEntry[];
    parent?: ActiveProcessSnapshot;
    children?: ActiveProcessSnapshot[];
    io?: ProcessIoSnapshot;
    network?: ProcessNetworkSnapshot;
    trust?: ProcessTrustSignals;
}

export type FullPolicyEvaluation = PolicyEvaluationBase<'FULL', ActiveProcessSnapshot> & {
    evidence: FullPolicyEvidence;
};


export type PolicyEvaluationResult =
    | LightPolicyEvaluation
    | StandardPolicyEvaluation
    | SurveillancePolicyEvaluation
    | FullPolicyEvaluation;

// LIGHT        -> cheap live signal
// STANDARD     -> normal observer decision
// SURVEILLANCE -> security/trust-aware review
// FULL         -> complete snapshot + history/tree evidence
