import {TelemetryHistoryEntry} from "../../policyEvaluation.js";
import {ProcessEventThresholds} from "@task-sentinel/shared";
import {PolicyEvaluationMode} from "../../types.js";


export interface EvaluateProcessScanDiffOptions {
    mode?: PolicyEvaluationMode;
    thresholds?: Partial<ResolvedProcessEventThresholds>;

    /**
     * Default: 5. This is in-memory live history for decision context only.
     * Persist long-term history in the ledger/audit database instead.
     */
    telemetryHistoryLimit?: number;

    /**
     * Default: false. When false, only snapshots with one or more events are returned.
     */
    emitUnchanged?: boolean;

    /**
     * Default: false. When false, likely background PID churn can be suppressed.
     */
    includeNoise?: boolean;

    /**
     * Optional mutable state that lets the evaluator keep history across scans.
     */
    state?: ProcessScanDiffState;

    /**
     * Process names that are noisy on Windows and should not dominate diff output.
     * Matching is case-insensitive. Only low-risk start/exit churn is suppressed.
     */
    noiseProcessNames?: string[];

    /**
     * Default: 5 minutes. Used for restart/churn tracking.
     */
    restartWindowMs?: number;

    /**
     * Default: 3. Number of logical restarts within restartWindowMs before it is no longer suppressed as noise.
     */
    restartLoopThreshold?: number;
}

export interface ProcessScanDiffState {
    telemetryHistoryByIdentity: Map<string, TelemetryHistoryEntry[]>;
    ghostConsecutiveByIdentity: Map<string, number>;
    restartEpochsByIdentity: Map<string, number[]>;
}

export type SnapshotIndex = {
    byPid: Map<number, import("@task-sentinel/shared").ActiveProcessSnapshot>;
    byIdentity: Map<string, import("@task-sentinel/shared").ActiveProcessSnapshot[]>;
};

export type ResolvedProcessEventThresholds = ProcessEventThresholds & {
    NEW_SUSPICIOUS_BINARY: number;
};

export type MatchedPrior = {
    prior?: import("@task-sentinel/shared").ActiveProcessSnapshot;
    matchedBy: 'PID' | 'IDENTITY' | 'NONE';
};

