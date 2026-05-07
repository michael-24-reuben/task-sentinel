import type {ActiveProcessSnapshot, ProcessEvent,} from '@task-sentinel/shared';
import type {PolicyEngineEvaluateContext, SnapshotLookup,} from './types.js';
import { DEFAULT_SAFETY_BOUNDARIES } from './safetyBoundaries.js';
import { matchUserDecisionRules } from './ruleMatcher.js';
import { createPolicyDecisionOutcome } from './decisionMatrix.js';
import {PolicyEvaluationResult} from "./policyEvaluation.js";

export class PolicyEngine {
    evaluate(result: PolicyEvaluationResult, context: PolicyEngineEvaluateContext,): PolicyEvaluationResult {
        const nowEpochMs = context.nowEpochMs ?? Date.now();
        let pid = ("pid" in result.process)? result.process.pid as number
            : ("identity" in result.process) ? result.process.identity.pid
                : -1;
        const snapshot = resolveSnapshot(context.snapshotLookup, pid);

        const matchedRules = matchUserDecisionRules({
            result,
            snapshot,
            rules: context.rules,
            nowEpochMs,
        });

        const outcome = createPolicyDecisionOutcome({
            result,
            snapshot,
            matchedRules,
            safetyBoundaries:
                context.safetyBoundaries ?? DEFAULT_SAFETY_BOUNDARIES,
        });

        if (matchedRules.length === 0) {
            return result;
        }

        return {
            ...result,
            events: appendUniqueEvents(result.events, outcome.eventsToAppend),
            action: outcome.action,
            reasons: appendUniqueStrings(result.reasons, outcome.reasons),
            matchedRuleIds: appendUniqueStrings(
                result.matchedRuleIds,
                outcome.matchedRuleIds,
            ),
            safeToAutoAct: outcome.safeToAutoAct,
        };
    }

    evaluateMany(results: PolicyEvaluationResult[], context: PolicyEngineEvaluateContext,): PolicyEvaluationResult[] {
        return results.map((result) => this.evaluate(result, context));
    }
}

function resolveSnapshot(snapshotLookup: SnapshotLookup | undefined, pid: number,): ActiveProcessSnapshot | undefined {
    if (!snapshotLookup) return undefined;

    if (snapshotLookup instanceof Map) {
        return snapshotLookup.get(pid);
    }

    return snapshotLookup(pid);
}

function appendUniqueEvents(current: ProcessEvent[], next: ProcessEvent[],): ProcessEvent[] {
    const seen = new Set<string>();
    const result: ProcessEvent[] = [];

    for (const event of [...current, ...next]) {
        const key = String(event);
        if (seen.has(key)) continue;

        seen.add(key);
        result.push(event);
    }

    return result;
}

function appendUniqueStrings(current: string[], next: string[],): string[] {
    const seen = new Set<string>();
    const result: string[] = [];

    for (const value of [...current, ...next]) {
        if (seen.has(value)) continue;

        seen.add(value);
        result.push(value);
    }

    return result;
}