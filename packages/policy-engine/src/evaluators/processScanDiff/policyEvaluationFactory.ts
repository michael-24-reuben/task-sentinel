import type {
    ActiveProcessSnapshot, BehaviorTag, ProcessEvent,
    ProcessResourceSnapshot, ProcessTelemetrySnapshot,
} from '@task-sentinel/shared';

import type {
    FullPolicyEvaluation, LightPolicyEvaluation, PolicyEvaluationResult,
    StandardPolicyEvaluation, SurveillancePolicyEvaluation, TelemetryHistoryEntry,
} from '../../policyEvaluation.js';

import type {ProcessScanDiffState,} from './processScanDiff.types.js';

import {getObserverAction, getSeverity, createReasons,} from './observerDecision.js';

import {normalizeProcessState,} from './normalization.js';

import {createTelemetryHistory,} from './telemetryHistory.js';
import {PolicyEvaluationAction, PolicyEvaluationMode} from "../../types.js";

export function createPolicyEvaluation(args: {
    mode: PolicyEvaluationMode;
    snapshot: ActiveProcessSnapshot;
    prior?: ActiveProcessSnapshot;
    events: ProcessEvent[];
    telemetryHistoryLimit: number;
    state: ProcessScanDiffState;
    identityKey: string;
}): PolicyEvaluationResult {
    const {
        mode,
        snapshot,
        prior,
        events,
        telemetryHistoryLimit,
        state,
        identityKey,
    } = args;

    switch (mode) {
        case 'LIGHT':
            return createLightPolicyEvaluation({snapshot, prior, events,});

        case 'STANDARD':
            return createStandardPolicyEvaluation({snapshot, prior, events,});

        case 'SURVEILLANCE':
            return createSurveillancePolicyEvaluation({snapshot, prior, events,});

        case 'FULL':
            return createFullPolicyEvaluation({snapshot, prior, events, telemetryHistoryLimit, state, identityKey,});

        default:
            return createStandardPolicyEvaluation({snapshot, prior, events,});
    }
}

function createLightPolicyEvaluation(args: {
    snapshot: ActiveProcessSnapshot;
    prior?: ActiveProcessSnapshot;
    events: ProcessEvent[];
}): LightPolicyEvaluation {
    const { snapshot, prior, events } = args;
    const base = createBaseEvaluationFields(snapshot, prior, events);

    return {
        ...base,
        mode: 'LIGHT',
        process: {
            observedAtEpochMs: snapshot.observedAtEpochMs,

            identity: {
                pid: snapshot.identity.pid,
                executableName: snapshot.identity.executableName,
                state: normalizeProcessState(snapshot.identity.state),
            },

            telemetry: {
                cpuPercent: snapshot.telemetry.cpuPercent,
                memoryMb: snapshot.telemetry.memoryMb,
                threads: snapshot.telemetry.threads,
                handles: snapshot.telemetry.handles,
            },

            classification: {
                activeFlags: snapshot.classification.activeFlags,
            },
        },
    };
}

function createStandardPolicyEvaluation(args: {
    snapshot: ActiveProcessSnapshot;
    prior?: ActiveProcessSnapshot;
    events: ProcessEvent[];
}): StandardPolicyEvaluation {
    const { snapshot, prior, events } = args;
    const base = createBaseEvaluationFields(snapshot, prior, events);

    return {
        ...base,
        mode: 'STANDARD',
        process: createStandardPolicyProcess(snapshot),
    };
}

function createSurveillancePolicyEvaluation(args: {
    snapshot: ActiveProcessSnapshot;
    prior?: ActiveProcessSnapshot;
    events: ProcessEvent[];
}): SurveillancePolicyEvaluation {
    const { snapshot, prior, events } = args;
    const base = createBaseEvaluationFields(snapshot, prior, events);

    return {
        ...base,
        mode: 'SURVEILLANCE',
        process: {
            ...createStandardPolicyProcess(snapshot),

            identity: {
                ...createStandardPolicyProcess(snapshot).identity,
                user: snapshot.identity.user ?? null,
            },

            trust: snapshot.trust,
            network: snapshot.network,
        },

        evidence: {
            suspiciousFlags: getSuspiciousFlags(snapshot.classification.activeFlags),
            trustReasons: snapshot.trust?.reasons ?? [],
            policyNotes: [],
        },
    };
}

function createFullPolicyEvaluation(args: {
    snapshot: ActiveProcessSnapshot;
    prior?: ActiveProcessSnapshot;
    events: ProcessEvent[];
    telemetryHistoryLimit: number;
    state: ProcessScanDiffState;
    identityKey: string;
}): FullPolicyEvaluation {
    const {
        snapshot,
        prior,
        events,
        telemetryHistoryLimit,
        state,
        identityKey,
    } = args;

    const base = createBaseEvaluationFields(snapshot, prior, events);

    return {
        ...base,
        mode: 'FULL',
        process: snapshot,

        evidence: {
            telemetryHistory: createFullTelemetryHistory({
                state,
                prior,
                telemetryHistoryLimit,
                identityKey,
            }),

            parent: prior,
            children: [],
            io: snapshot.io,
            network: snapshot.network,
            trust: snapshot.trust,
        },
    };
}

function createBaseEvaluationFields(
    snapshot: ActiveProcessSnapshot,
    prior: ActiveProcessSnapshot | undefined,
    events: ProcessEvent[],
): Omit<StandardPolicyEvaluation, 'mode' | 'process'> {
    const severity = getSeverity(snapshot, events);
    const action = getObserverAction(events, severity) as PolicyEvaluationAction;
    const reasons = createReasons(events, snapshot, prior);

    return {
        severity,
        events,
        action,
        reasons,
        matchedRuleIds: [],
        safeToAutoAct: false,
    };
}

function createStandardPolicyProcess(snapshot: ActiveProcessSnapshot,): StandardPolicyEvaluation['process'] {
    const { gpu: _gpuTelemetry, ...telemetryWithoutGpu } = snapshot.telemetry;

    return {
        observedAtEpochMs: snapshot.observedAtEpochMs,

        identity: {
            pid: snapshot.identity.pid,
            parentPid: snapshot.identity.parentPid ?? null,
            executableName: snapshot.identity.executableName,
            executionPath: snapshot.identity.executionPath ?? null,
            commandLine: snapshot.identity.commandLine ?? null,
            state: normalizeProcessState(snapshot.identity.state),
        },

        resources: {
            cpuSeconds: snapshot.resources.cpuSeconds,
            memory: snapshot.resources.memory,
            threads: snapshot.resources.threads,
            handles: snapshot.resources.handles,
            disk: snapshot.resources.disk,
        },

        telemetry: telemetryWithoutGpu,

        lifecycle: snapshot.lifecycle
            ? {
                startTime: snapshot.lifecycle.startTime ?? null,
                uptimeSeconds: snapshot.lifecycle.uptimeSeconds,
            }
            : undefined,

        window: snapshot.window,

        classification: snapshot.classification,
    };
}

function createFullTelemetryHistory(args: {
    state: ProcessScanDiffState;
    prior?: ActiveProcessSnapshot;
    telemetryHistoryLimit: number;
    identityKey: string;
}): TelemetryHistoryEntry[] {
    const {
        state,
        prior,
        telemetryHistoryLimit,
        identityKey,
    } = args;

    const history = createTelemetryHistory(
        state,
        prior,
        telemetryHistoryLimit,
        identityKey,
    );

    return history.map((entry) => ({
        observedAtEpochMs: entry.observedAtEpochMs,
        telemetry: entry.telemetry as ProcessTelemetrySnapshot,
        resources: requireFieldInObjOrDefault(
            entry,
            'resources',
            prior?.resources ?? createEmptyResources(),
        ),
        activeFlags: entry.activeFlags,
        events: entry.events,
    }));
}

function getSuspiciousFlags(flags: readonly BehaviorTag[]): BehaviorTag[] {
    const suspicious = new Set<string>([
        'UNSIGNED',
        'SUSPICIOUS_PATH',
        'NETWORK_HEAVY',
        'PENDING_REVIEW',
        'POLICY_VIOLATION',
        'GHOST_PROCESS',
        'ORPHANED',
    ]);

    return flags.filter((flag) => suspicious.has(String(flag)));
}

function createEmptyResources(): ProcessResourceSnapshot {
    return {
        cpuSeconds: 0,

        memory: {
            currentMb: 0,
        },

        threads: 0,
        handles: 0,

        gpu: {
            usagePercent: 0,
        },

        disk: {
            readBytes: 0,
            writeBytes: 0,
        },
    };
}

export function requireFieldInObjOrDefault<T extends object, K extends PropertyKey, U, >(
    obj: T,
    field: K,
    defaultValue: U,
): K extends keyof T ? NonNullable<T[K]> | U : U {
    if (field in obj) {
        return ((obj as Record<K, unknown>)[field] ?? defaultValue) as any;
    }

    return defaultValue as any;
}