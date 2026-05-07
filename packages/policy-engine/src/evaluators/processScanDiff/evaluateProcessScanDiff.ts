import { ActiveProcessSnapshot } from "@task-sentinel/shared";
import { EvaluateProcessScanDiffOptions } from "./processScanDiff.types.js";
import {
    DEFAULT_TELEMETRY_HISTORY_LIMIT,
    DEFAULT_RESTART_WINDOW_MS,
    DEFAULT_RESTART_LOOP_THRESHOLD,
    resolveThresholds,
} from "./processScanDiff.defaults.js";
import { createProcessScanDiffState, recordRestart, updateStateForSnapshot, pruneState } from "./processScanDiffState.js";
import { createSnapshotIndex } from "./snapshotIndex.js";
import { makeProcessIdentityKey } from "./processIdentityKey.js";
import { findBestPrior } from "./priorMatching.js";
import { detectCurrentProcessEvents } from "./eventDetection.js";
import { shouldSuppressAsNoise, createNoiseSet } from "./noiseSuppression.js";
import { createPolicyEvaluation } from "./policyEvaluationFactory.js";
import { markExited } from "./lifecycleDetectors.js";
import {PolicyEvaluationResult} from "../../policyEvaluation.js";

/**
 * Produces scan-diff PolicyEvaluation records from previous/current snapshots.
 *
 * This evaluator is intentionally limited to observer/diff events. It does not apply
 * user policy rules or execute actions. Policy/action engines should append
 * POLICY_MATCHED, ACTION_RECOMMENDED, and ACTION_TAKEN after this step.
 */
export function evaluateProcessScanDiff(
    previous: Iterable<ActiveProcessSnapshot>,
    current: Iterable<ActiveProcessSnapshot>,
    options: EvaluateProcessScanDiffOptions = {},
): PolicyEvaluationResult[] {
    const mode = options.mode ?? 'FULL';
    const thresholds = resolveThresholds(options.thresholds);
    const telemetryHistoryLimit = options.telemetryHistoryLimit ?? DEFAULT_TELEMETRY_HISTORY_LIMIT;
    const emitUnchanged = options.emitUnchanged ?? false;
    const includeNoise = options.includeNoise ?? false;
    const state = options.state ?? createProcessScanDiffState();
    const restartWindowMs = options.restartWindowMs ?? DEFAULT_RESTART_WINDOW_MS;
    const restartLoopThreshold = options.restartLoopThreshold ?? DEFAULT_RESTART_LOOP_THRESHOLD;
    const noiseProcessNames = createNoiseSet(options.noiseProcessNames);

    const previousIndex = createSnapshotIndex(previous);
    const currentIndex = createSnapshotIndex(current);
    const matchedPreviousPids = new Set<number>();
    const results: PolicyEvaluationResult[] = [];

    for (const snapshot of currentIndex.byPid.values()) {
        const identityKey = makeProcessIdentityKey(snapshot.identity);
        const match = findBestPrior(snapshot, previousIndex, matchedPreviousPids);
        const prior = match.prior;

        if (prior) matchedPreviousPids.add(prior.identity.pid);

        const events = detectCurrentProcessEvents({
            snapshot,
            prior,
            matchedBy: match.matchedBy,
            previousIndex,
            currentIndex,
            thresholds,
            state,
            identityKey,
        });

        if (match.matchedBy === 'IDENTITY' && prior && prior.identity.pid !== snapshot.identity.pid) {
            recordRestart(state, identityKey, snapshot.observedAtEpochMs, restartWindowMs);
        }

        const suppressed = shouldSuppressAsNoise({
            snapshot,
            events,
            includeNoise,
            noiseProcessNames,
            state,
            identityKey,
            restartLoopThreshold,
        });

        if (!suppressed && (emitUnchanged || events.length > 0)) {
            results.push(
                createPolicyEvaluation({
                    mode,
                    snapshot,
                    prior,
                    events,
                    telemetryHistoryLimit,
                    state,
                    identityKey,
                }),
            );
        }

        updateStateForSnapshot(state, snapshot, events, telemetryHistoryLimit, identityKey);
    }

    for (const snapshot of previousIndex.byPid.values()) {
        if (matchedPreviousPids.has(snapshot.identity.pid)) continue;
        if (currentIndex.byPid.has(snapshot.identity.pid)) continue;

        const identityKey = makeProcessIdentityKey(snapshot.identity);
        const events = ['PROCESS_EXITED'] as const;

        const suppressed = shouldSuppressAsNoise({
            snapshot,
            events: [...events],
            includeNoise,
            noiseProcessNames,
            state,
            identityKey,
            restartLoopThreshold,
        });

        if (!suppressed) {
            results.push(
                createPolicyEvaluation({
                    mode,
                    snapshot: markExited(snapshot),
                    prior: snapshot,
                    events: [...events],
                    telemetryHistoryLimit,
                    state,
                    identityKey,
                }),
            );
        }
    }

    pruneState(state, currentIndex, telemetryHistoryLimit);

    return results;
}

