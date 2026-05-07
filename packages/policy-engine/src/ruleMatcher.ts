import type {
    ActiveProcessSnapshot,
    UserDecisionMatchType,
    UserDecisionRule,
    UserDecisionTarget,
} from '@task-sentinel/shared';

import type { MatchedUserDecisionRule } from './types.js';
import type { PolicyEvaluationResult } from './policyEvaluation.js';
import {requireFieldInObjOrDefault} from "./tools.js";

type PolicyProcessLike = PolicyEvaluationResult['process'];

export function matchUserDecisionRules(args: {
    result: PolicyEvaluationResult;
    snapshot?: ActiveProcessSnapshot;
    rules: UserDecisionRule[];
    nowEpochMs: number;
}): MatchedUserDecisionRule[] {
    const { result, snapshot, rules, nowEpochMs } = args;

    return rules
        .filter((rule) => isRuleEnabled(rule, nowEpochMs))
        .map((rule) =>
            matchUserDecisionRule({
                rule,
                result,
                snapshot,
                nowEpochMs,
            }),
        )
        .filter((match): match is MatchedUserDecisionRule => Boolean(match))
        .sort((a, b) => b.priority - a.priority);
}

function matchUserDecisionRule(args: {
    rule: UserDecisionRule;
    result: PolicyEvaluationResult;
    snapshot?: ActiveProcessSnapshot;
    nowEpochMs: number;
}): MatchedUserDecisionRule | undefined {
    const { rule, result, snapshot, nowEpochMs } = args;
    const reasons: string[] = [];

    if (!matchesPrimaryPattern(rule, result, snapshot)) {
        return undefined;
    }

    if (!matchesStructuredTarget(rule.target, result, snapshot)) {
        return undefined;
    }

    if (!matchesConstraint(rule, result, snapshot, nowEpochMs)) {
        return undefined;
    }

    reasons.push(`Matched user rule ${rule.ruleId}.`);

    if (rule.userNotes) {
        reasons.push(`User note: ${rule.userNotes}`);
    }

    return {
        rule,
        priority: getRulePriority(rule),
        reasons,
    };
}

function isRuleEnabled(rule: UserDecisionRule, nowEpochMs: number): boolean {
    if (rule.enabled === false) return false;

    return !(typeof rule.expirationEpochMs === 'number' &&
        rule.expirationEpochMs <= nowEpochMs);
}

function matchesPrimaryPattern(
    rule: UserDecisionRule,
    result: PolicyEvaluationResult,
    snapshot?: ActiveProcessSnapshot,
): boolean {
    if (!rule.targetPattern) return true;

    const field = rule.targetField ?? 'executableName';
    const value = getTargetFieldValue(field, result, snapshot);

    if (!value) return false;

    return matchesPattern(
        value,
        rule.targetPattern,
        (rule.matchType ?? 'EXACT') as UserDecisionMatchType,
    );
}

function matchesStructuredTarget(
    target: UserDecisionTarget | undefined,
    result: PolicyEvaluationResult,
    snapshot?: ActiveProcessSnapshot,
): boolean {
    if (!target) return true;

    if (
        target.executableName &&
        !equalsIgnoreCase(target.executableName, getExecutableName(result, snapshot))
    ) {
        return false;
    }

    if (
        target.executionPath &&
        !equalsIgnoreCase(target.executionPath, getExecutionPath(result, snapshot))
    ) {
        return false;
    }

    if (
        target.commandLine &&
        !includesIgnoreCase(getCommandLine(result, snapshot), target.commandLine)
    ) {
        return false;
    }

    if (
        target.domain &&
        !equalsIgnoreCase(target.domain, getDomain(result, snapshot))
    ) {
        return false;
    }

    if (
        target.vitality &&
        !equalsIgnoreCase(target.vitality, getVitality(result, snapshot))
    ) {
        return false;
    }

    if (
        target.signaturePublisher &&
        !equalsIgnoreCase(
            target.signaturePublisher,
            getSignaturePublisher(result, snapshot),
        )
    ) {
        return false;
    }

    if (
        target.metadataPublisher &&
        !equalsIgnoreCase(
            target.metadataPublisher,
            getMetadataPublisher(result, snapshot),
        )
    ) {
        return false;
    }

    if (
        target.sha256 &&
        !equalsIgnoreCase(target.sha256, getSha256(result, snapshot))
    ) {
        return false;
    }

    if (target.activeFlags?.length) {
        const flags = new Set(getActiveFlags(result, snapshot).map(normalize));

        for (const flag of target.activeFlags) {
            if (!flags.has(normalize(flag))) return false;
        }
    }

    if (target.events?.length) {
        const events = new Set(result.events.map(normalize));

        for (const event of target.events) {
            if (!events.has(normalize(event))) return false;
        }
    }

    return true;
}

function matchesConstraint(
    rule: UserDecisionRule,
    result: PolicyEvaluationResult,
    snapshot: ActiveProcessSnapshot | undefined,
    nowEpochMs: number,
): boolean {
    switch (rule.constraintType) {
        case 'ALWAYS_ACTIVE':
            return true;

        case 'RESOURCE_CAPPING':
            return matchesResourceCapping(rule, result, snapshot);

        case 'TIME_RESTRICTED':
            return matchesTimeWindow(rule, nowEpochMs);

        case 'CONTEXTUAL_SAFETY':
            return matchesContextRequirement(rule, result, snapshot);

        default:
            return false;
    }
}

function matchesResourceCapping(
    rule: UserDecisionRule,
    result: PolicyEvaluationResult,
    snapshot?: ActiveProcessSnapshot,
): boolean {
    const limits = rule.resourceLimits;
    if (!limits) return false;

    const telemetry = getTelemetry(result, snapshot);
    if (!telemetry) return false;

    if (typeof limits.cpuPercent === 'number' && telemetry.cpuPercent >= limits.cpuPercent) {
        return true;
    }

    if (typeof limits.memoryMb === 'number' && telemetry.memoryMb >= limits.memoryMb) {
        return true;
    }

    if (typeof limits.connectionCount === 'number' && getNetworkConnectionCount(telemetry) >= limits.connectionCount) {
        return true;
    }

    if (typeof limits.networkTotalBytesPerSecond === 'number' && getNetworkTotalBytesPerSecond(telemetry) >= limits.networkTotalBytesPerSecond) {
        return true;
    }

    return typeof limits.diskTotalBytesPerSecond === 'number' &&
        getDiskTotalBytesPerSecond(telemetry) >= limits.diskTotalBytesPerSecond;


}

function matchesTimeWindow(rule: UserDecisionRule, nowEpochMs: number): boolean {
    const window = rule.timeWindow;
    if (!window) return false;

    const now = new Date(nowEpochMs);
    const currentMinutes = now.getHours() * 60 + now.getMinutes();

    const startMinutes = parseLocalTimeToMinutes(window.startLocalTime);
    const endMinutes = parseLocalTimeToMinutes(window.endLocalTime);

    if (startMinutes === undefined || endMinutes === undefined) {
        return false;
    }

    if (startMinutes <= endMinutes) {
        return currentMinutes >= startMinutes && currentMinutes <= endMinutes;
    }

    return currentMinutes >= startMinutes || currentMinutes <= endMinutes;
}

function matchesContextRequirement(
    rule: UserDecisionRule,
    result: PolicyEvaluationResult,
    snapshot?: ActiveProcessSnapshot,
): boolean {
    const context = rule.context;
    if (!context) return false;

    if (context.requiredDomain && !equalsIgnoreCase(context.requiredDomain, getDomain(result, snapshot))) {
        return false;
    }

    if (context.requiredVitality && !equalsIgnoreCase(context.requiredVitality, getVitality(result, snapshot))) {
        return false;
    }

    const flags = new Set(getActiveFlags(result, snapshot).map(normalize));

    for (const flag of context.requiredFlags ?? []) {
        if (!flags.has(normalize(flag))) return false;
    }

    for (const flag of context.forbiddenFlags ?? []) {
        if (flags.has(normalize(flag))) return false;
    }

    if (context.requireValidSignature === true && getTrust(result, snapshot)?.signature?.valid !== true) {
        return false;
    }

    return !(context.requireKnownPath === true &&
        getTrust(result, snapshot)?.path?.known !== true);
}

function getRulePriority(rule: UserDecisionRule): number {
    const decisionPriority = {
        AUTO_KILL: 600,
        REQUIRE_CONFIRMATION: 500,
        SNOOZE: 400,
        WHITELIST: 300,
        MONITOR: 200,
        IGNORE: 100,
    } satisfies Record<string, number>;

    const constraintBonus = {
        CONTEXTUAL_SAFETY: 40,
        RESOURCE_CAPPING: 30,
        TIME_RESTRICTED: 20,
        ALWAYS_ACTIVE: 10,
    } satisfies Record<string, number>;

    const targetSpecificity =
        Object.values(rule.target ?? {}).filter(Boolean).length * 5;

    return (
        decisionPriority[rule.decision] +
        constraintBonus[rule.constraintType] +
        targetSpecificity
    );
}

function getTargetFieldValue(field: keyof UserDecisionTarget, result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    switch (field) {
        case 'executableName':
            return getExecutableName(result, snapshot);

        case 'executionPath':
            return getExecutionPath(result, snapshot);

        case 'commandLine':
            return getCommandLine(result, snapshot);

        case 'signaturePublisher':
            return getSignaturePublisher(result, snapshot);

        case 'metadataPublisher':
            return getMetadataPublisher(result, snapshot);

        case 'sha256':
            return getSha256(result, snapshot);

        case 'domain':
            return getDomain(result, snapshot);

        case 'vitality':
            return getVitality(result, snapshot);

        case 'activeFlags':
            return getActiveFlags(result, snapshot).join(',');

        case 'events':
            return result.events.join(',');

        default:
            return undefined;
    }
}

function getExecutableName(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return (
        snapshot?.identity.executableName ??
        result.process.identity?.executableName ??
        undefined
    );
}

function getExecutionPath(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return (
        snapshot?.identity.executionPath ??
        requireFieldInObjOrDefault(result.process.identity, "executionPath", undefined)
    );
}

function getCommandLine(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return (
        snapshot?.identity.commandLine ??
        requireFieldInObjOrDefault(result.process.identity, "commandLine", undefined)
    );
}

function getDomain(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return String(
        snapshot?.classification?.domain ??
        requireFieldInObjOrDefault(result.process.classification, "domain", '')
    );
}

function getVitality(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return String(
        snapshot?.classification?.vitality ??
        requireFieldInObjOrDefault(result.process.classification, "vitality", '')
    );
}

function getActiveFlags(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): readonly string[] {
    return (
        snapshot?.classification?.activeFlags ??
        result.process.classification?.activeFlags ??
        []
    );
}

function getTelemetry(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): ActiveProcessSnapshot['telemetry'] | PolicyProcessLike['telemetry'] | undefined {
    return snapshot?.telemetry ?? result.process.telemetry;
}

function getTrust(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): ActiveProcessSnapshot['trust'] | undefined {
    return snapshot?.trust ?? requireFieldInObjOrDefault(result.process, "trust", undefined);
}

function getSignaturePublisher(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return getTrust(result, snapshot)?.signature?.publisher ?? undefined;
}

function getMetadataPublisher(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return getTrust(result, snapshot)?.metadata?.publisher ?? undefined;
}

function getSha256(result: PolicyEvaluationResult, snapshot?: ActiveProcessSnapshot,): string | undefined {
    return getTrust(result, snapshot)?.file?.sha256 ?? undefined;
}

function getNetworkConnectionCount(telemetry: unknown): number {
    const network = getObjectProperty(telemetry, 'network');

    return getNumberProperty(network, 'connectionCount')
        ?? getNumberProperty(network, 'connections')
        ?? -1;
}

function getNetworkTotalBytesPerSecond(telemetry: unknown): number {
    const network = getObjectProperty(telemetry, 'network');

    return getNumberProperty(network, 'totalBytesPerSecond')
        ?? getNumberProperty(network, 'ttlBytes')
        ?? -1;
}

function getDiskTotalBytesPerSecond(telemetry: unknown): number {
    const disk = getObjectProperty(telemetry, 'disk');

    return getNumberProperty(disk, 'totalBytesPerSecond')
        ?? getNumberProperty(disk, 'ttlBytes')
        ?? -1;
}

function getObjectProperty(value: unknown, key: string): Record<string, unknown> | undefined {
    if (!value || typeof value !== 'object') return undefined;

    const property = (value as Record<string, unknown>)[key];

    if (!property || typeof property !== 'object') return undefined;

    return property as Record<string, unknown>;
}

function getNumberProperty(value: Record<string, unknown> | undefined, key: string,): number | undefined {
    const property = value?.[key];

    return typeof property === 'number' ? property : undefined;
}

function matchesPattern(value: string, pattern: string, matchType: UserDecisionMatchType,): boolean {
    switch (matchType) {
        case 'EXACT':
            return equalsIgnoreCase(value, pattern);

        case 'REGEX':
            return matchesRegex(value, pattern);

        case 'GLOB':
            return globToRegExp(pattern).test(value);

        default:
            return false;
    }
}

function matchesRegex(value: string, pattern: string): boolean {
    try {
        return new RegExp(pattern, 'i').test(value);
    } catch {
        return false;
    }
}

function globToRegExp(pattern: string): RegExp {
    const escaped = pattern
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*')
        .replace(/\?/g, '.');

    return new RegExp(`^${escaped}$`, 'i');
}

function parseLocalTimeToMinutes(value: string): number | undefined {
    const match = value.match(/^(\d{1,2}):(\d{2})$/);
    if (!match) return undefined;

    const hours = Number(match[1]);
    const minutes = Number(match[2]);

    if (hours < 0 || hours > 23) return undefined;
    if (minutes < 0 || minutes > 59) return undefined;

    return hours * 60 + minutes;
}

function equalsIgnoreCase(a: unknown, b: unknown): boolean {
    return normalize(a) === normalize(b);
}

function includesIgnoreCase(value: unknown, expected: string): boolean {
    return normalize(value).includes(normalize(expected));
}

function normalize(value: unknown): string {
    return String(value ?? '').trim().toLowerCase();
}