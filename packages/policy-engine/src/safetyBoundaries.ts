import type {
    ActiveProcessSnapshot,
    ProcessDomain,
    Vitality,
} from '@task-sentinel/shared';
import type { PolicyEvaluationResult } from './policyEvaluation.js';
import type { SafetyBoundaries } from './types.js';

export const DEFAULT_SAFETY_BOUNDARIES: SafetyBoundaries = {
    neverAutoKillVitalities: ['CORE_OS'],

    requireConfirmationVitalities: [
        'SYSTEM_SUPPORT',
    ],

    neverAutoKillExecutableNames: [
        'system',
        'registry',
        'smss.exe',
        'csrss.exe',
        'wininit.exe',
        'winlogon.exe',
        'services.exe',
        'lsass.exe',
        'fontdrvhost.exe',
    ],

    requireConfirmationExecutableNames: [
        'svchost.exe',
        'dwm.exe',
        'explorer.exe',
        'taskhostw.exe',
        'runtimebroker.exe',
    ],

    neverAutoKillDomains: [],

    requireConfirmationDomains: [
        'HARDWARE_UTILITY',
        'CONNECTIVITY_SYNC',
    ],
};

export type SafetyBoundaryResult =
    | {
    allowed: true;
    downgradedToConfirmation: false;
    reasons: string[];
}
    | {
    allowed: false;
    downgradedToConfirmation: false;
    reasons: string[];
}
    | {
    allowed: true;
    downgradedToConfirmation: true;
    reasons: string[];
};

export interface AutoKillSafetyInput {
    result: PolicyEvaluationResult;

    /**
     * Optional richer source of truth.
     *
     * Useful when a LIGHT/STANDARD evaluation has a projected process shape,
     * but the caller still has the original full snapshot available.
     */
    snapshot?: ActiveProcessSnapshot;

    safetyBoundaries?: SafetyBoundaries;
}

export function evaluateAutoKillSafety({result, snapshot, safetyBoundaries = DEFAULT_SAFETY_BOUNDARIES,}: AutoKillSafetyInput): SafetyBoundaryResult {
    const process = snapshot ?? result.process;

    const executableName = process.identity.executableName;
    const vitality = (("vitality" in process.classification)? process.classification?.vitality: undefined) as Vitality | undefined;
    const domain = (("domain" in process.classification)? process.classification?.domain: "UNKNOWN") as ProcessDomain;

    const normalizedExecutableName = normalize(executableName);
    const normalizedVitality = normalize(vitality);
    const normalizedDomain = normalize(domain);

    const neverNames = normalizedSet(
        safetyBoundaries.neverAutoKillExecutableNames,
    );

    const confirmNames = normalizedSet(
        safetyBoundaries.requireConfirmationExecutableNames,
    );

    const neverVitalities = normalizedSet(
        safetyBoundaries.neverAutoKillVitalities,
    );

    const confirmVitalities = normalizedSet(
        safetyBoundaries.requireConfirmationVitalities,
    );

    const neverDomains = normalizedSet(
        safetyBoundaries.neverAutoKillDomains,
    );

    const confirmDomains = normalizedSet(
        safetyBoundaries.requireConfirmationDomains,
    );

    if (neverNames.has(normalizedExecutableName)) {
        return blockAutoKill(
            `Auto-kill blocked: ${executableName} is protected by executable safety boundary.`,
        );
    }

    if (neverVitalities.has(normalizedVitality)) {
        return blockAutoKill(
            `Auto-kill blocked: process vitality ${vitality} is protected.`,
        );
    }

    if (neverDomains.has(normalizedDomain)) {
        return blockAutoKill(
            `Auto-kill blocked: process domain ${domain} is protected.`,
        );
    }

    if (confirmNames.has(normalizedExecutableName)) {
        return downgradeToConfirmation(
            `Auto-kill downgraded: ${executableName} requires confirmation.`,
        );
    }

    if (confirmVitalities.has(normalizedVitality)) {
        return downgradeToConfirmation(
            `Auto-kill downgraded: vitality ${vitality} requires confirmation.`,
        );
    }

    if (confirmDomains.has(normalizedDomain)) {
        return downgradeToConfirmation(
            `Auto-kill downgraded: domain ${domain} requires confirmation.`,
        );
    }

    return {
        allowed: true,
        downgradedToConfirmation: false,
        reasons: [],
    };
}

export function applyAutoKillSafety(
    result: PolicyEvaluationResult,
    safety: SafetyBoundaryResult,
): PolicyEvaluationResult {
    if (result.action !== 'AUTO_KILL') {
        return result;
    }

    if (!safety.allowed) {
        return {
            ...result,
            action: 'REQUIRE_CONFIRMATION',
            safeToAutoAct: false,
            reasons: [
                ...result.reasons,
                ...safety.reasons,
            ],
        };
    }

    if (safety.downgradedToConfirmation) {
        return {
            ...result,
            action: 'REQUIRE_CONFIRMATION',
            safeToAutoAct: false,
            reasons: [
                ...result.reasons,
                ...safety.reasons,
            ],
        };
    }

    return {
        ...result,
        safeToAutoAct: true,
        reasons: [
            ...result.reasons,
            ...safety.reasons,
        ],
    };
}

function blockAutoKill(reason: string): SafetyBoundaryResult {
    return {
        allowed: false,
        downgradedToConfirmation: false,
        reasons: [reason],
    };
}

function downgradeToConfirmation(reason: string): SafetyBoundaryResult {
    return {
        allowed: true,
        downgradedToConfirmation: true,
        reasons: [reason],
    };
}

function normalizedSet(values: readonly unknown[]): Set<string> {
    return new Set(values.map(normalize));
}

function normalize(value: unknown): string {
    return String(value ?? '').trim().toLowerCase();
}