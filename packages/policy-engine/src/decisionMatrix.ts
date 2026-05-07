import type {ActiveProcessSnapshot, ProcessEvent,} from '@task-sentinel/shared';
import type {MatchedUserDecisionRule, PolicyDecisionOutcome, SafetyBoundaries,} from './types.js';
import {DEFAULT_SAFETY_BOUNDARIES, evaluateAutoKillSafety,} from './safetyBoundaries.js';
import {PolicyEvaluationResult} from "./policyEvaluation.js";

export function createPolicyDecisionOutcome(args: {
    result: PolicyEvaluationResult;
    snapshot?: ActiveProcessSnapshot;
    matchedRules: MatchedUserDecisionRule[];
    safetyBoundaries?: SafetyBoundaries;
}): PolicyDecisionOutcome {
    const {
        result,
        snapshot,
        matchedRules,
        safetyBoundaries = DEFAULT_SAFETY_BOUNDARIES,
    } = args;

    if (matchedRules.length === 0) {
        return {
            decision: 'MONITOR',
            action: result.action,
            safeToAutoAct: false,
            matchedRuleIds: [],
            reasons: [],
            eventsToAppend: [],
        };
    }

    const selected = matchedRules[0];
    const decision = selected.rule.decision;

    const baseReasons = [
        ...selected.reasons,
        `Selected user decision: ${decision}.`,
    ];

    switch (decision) {
        case 'IGNORE':
            return {
                decision,
                action: 'IGNORE',
                safeToAutoAct: false,
                matchedRuleIds: matchedRules.map((match) => match.rule.ruleId),
                reasons: baseReasons,
                eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
            };

        case 'MONITOR':
            return {
                decision,
                action: 'OBSERVE',
                safeToAutoAct: false,
                matchedRuleIds: matchedRules.map((match) => match.rule.ruleId),
                reasons: baseReasons,
                eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
            };

        case 'WHITELIST':
            return {
                decision,
                action: 'ALLOW_TRUSTED',
                safeToAutoAct: false,
                matchedRuleIds: matchedRules.map((match) => match.rule.ruleId),
                reasons: [
                    ...baseReasons,
                    'Whitelist lowers alert friction but does not exempt the process from future inspection.',
                ],
                eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
            };

        case 'SNOOZE':
            return {
                decision,
                action: 'SNOOZE',
                safeToAutoAct: false,
                matchedRuleIds: matchedRules.map((match) => match.rule.ruleId),
                reasons: baseReasons,
                eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
            };

        case 'REQUIRE_CONFIRMATION':
            return {
                decision,
                action: 'REQUIRE_CONFIRMATION',
                safeToAutoAct: false,
                matchedRuleIds: matchedRules.map((match) => match.rule.ruleId),
                reasons: baseReasons,
                eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
            };

        case 'AUTO_KILL':
            return createAutoKillOutcome({
                result,
                snapshot,
                matchedRules,
                safetyBoundaries,
                baseReasons,
            });

        default:
            return assertNeverDecision(decision);
    }
}

function createAutoKillOutcome(args: {
    result: PolicyEvaluationResult;
    snapshot?: ActiveProcessSnapshot;
    matchedRules: MatchedUserDecisionRule[];
    safetyBoundaries: SafetyBoundaries;
    baseReasons: string[];
}): PolicyDecisionOutcome {
    const {
        result,
        snapshot,
        matchedRules,
        safetyBoundaries,
        baseReasons,
    } = args;

    const safety = evaluateAutoKillSafety({
        result,
        snapshot,
        safetyBoundaries,
    });

    const matchedRuleIds = matchedRules.map((match) => match.rule.ruleId);

    if (!safety.allowed) {
        return {
            decision: 'REQUIRE_CONFIRMATION',
            action: 'BLOCKED_BY_SAFETY_BOUNDARY',
            safeToAutoAct: false,
            matchedRuleIds,
            reasons: [
                ...baseReasons,
                ...safety.reasons,
            ],
            eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
        };
    }

    if (safety.downgradedToConfirmation) {
        return {
            decision: 'REQUIRE_CONFIRMATION',
            action: 'REQUIRE_CONFIRMATION',
            safeToAutoAct: false,
            matchedRuleIds,
            reasons: [
                ...baseReasons,
                ...safety.reasons,
            ],
            eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
        };
    }

    return {
        decision: 'AUTO_KILL',
        action: 'AUTO_KILL_RECOMMENDED',
        safeToAutoAct: true,
        matchedRuleIds,
        reasons: [
            ...baseReasons,
            'Auto-kill is policy-approved, but execution is still deferred to ActionEngine.',
        ],
        eventsToAppend: ['POLICY_MATCHED', 'ACTION_RECOMMENDED'] as ProcessEvent[],
    };
}

function assertNeverDecision(decision: never): never {
    throw new Error(`Unhandled user decision: ${decision}`);
}