import type {
    ActiveProcessSnapshot, ProcessDomain,
    ProcessEvent, Vitality,
} from '@task-sentinel/shared';

import type {
    UserDecision,
    UserDecisionRule,
} from '@task-sentinel/shared';


export type SnapshotLookup =
    | Map<number, ActiveProcessSnapshot>
    | ((pid: number) => ActiveProcessSnapshot | undefined);


export interface SafetyBoundaries {
    neverAutoKillVitalities: Vitality[];
    requireConfirmationVitalities: Vitality[];

    neverAutoKillExecutableNames: string[];
    requireConfirmationExecutableNames: string[];

    neverAutoKillDomains: ProcessDomain[];
    requireConfirmationDomains: ProcessDomain[];
}

export interface PolicyEngineEvaluateContext {
    rules: UserDecisionRule[];
    snapshotLookup?: SnapshotLookup;
    safetyBoundaries?: SafetyBoundaries;
    nowEpochMs?: number;
}

export interface MatchedUserDecisionRule {
    rule: UserDecisionRule;
    priority: number;
    reasons: string[];
}

export interface PolicyDecisionOutcome {
    decision: UserDecision;
    action: PolicyEvaluationAction;
    safeToAutoAct: boolean;
    matchedRuleIds: string[];
    reasons: string[];
    eventsToAppend: ProcessEvent[];
}


export type PolicyEvaluationMode =
    | 'LIGHT'
    | 'STANDARD'
    | 'SURVEILLANCE'
    | 'FULL';

export type ScanDiffSeverity =
    | 'LOW'
    | 'MEDIUM'
    | 'HIGH'
    | 'CRITICAL';

export type PolicyEvaluationAction =
    | 'ALLOW_TRUSTED'
    | 'IGNORE'
    | 'BLOCKED_BY_SAFETY_BOUNDARY'
    | 'OBSERVE'
    | 'NOTIFY'
    | 'REQUIRE_CONFIRMATION'
    | 'SNOOZE'
    | 'AUTO_KILL'
    | 'AUTO_KILL_RECOMMENDED'
    | 'QUARANTINE'
    | 'NOOP';

export interface PolicyEvaluationBase<TMode extends PolicyEvaluationMode, TProcess> {
    mode: TMode;
    severity: ScanDiffSeverity;

    process: TProcess;

    events: ProcessEvent[];
    action: PolicyEvaluationAction;
    reasons: string[];
    matchedRuleIds: string[];

    safeToAutoAct: boolean;
}

