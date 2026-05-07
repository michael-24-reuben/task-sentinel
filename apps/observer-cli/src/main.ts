import type {UserDecisionRule} from '@task-sentinel/shared';
import {
    aliasesForScriptSections,
    approveProcessCollectionFields,
    FAST_SCAN,
    FULL_AUDIT,
    FULL_PROFILE,
    STANDARD_PROFILE,
    type ProcessCollectionProfile,
    ProcessCollector, resolveScanSections,
    type ScriptSection,
    STANDARD_SCAN,
    SURVEILLANCE_PROFILE, SURVEILLANCE_SCAN, FAST_PROFILE,
} from '@task-sentinel/collector';
import {runObserver,} from './observer.js';
import {CliOptions, DEFAULT_OPTIONS} from "./cliOptions.js";
import {PolicyEvaluationMode} from "@task-sentinel/policy-engine";

let SCAN_LEVEL_MODE: PolicyEvaluationMode = DEFAULT_OPTIONS.scanLevelMode;

const MODE_TO_SCAN_LEVEL = {
    LIGHT: FAST_SCAN,
    STANDARD: STANDARD_SCAN,
    SURVEILLANCE: SURVEILLANCE_SCAN,
    FULL: FULL_AUDIT,
} as const satisfies Record<PolicyEvaluationMode, ScriptSection[]>;

const MODE_TO_PROFILE = {
    LIGHT: FAST_PROFILE,
    STANDARD: STANDARD_PROFILE,
    SURVEILLANCE: SURVEILLANCE_PROFILE,
    FULL: FULL_PROFILE,
} as const satisfies Record<PolicyEvaluationMode, ProcessCollectionProfile>;


function parseNumberArg(args: string[], name: string, fallback: number): number {
    const prefix = `--${name}=`;
    const match = args.find((arg) => arg.startsWith(prefix));
    if (!match) return fallback;

    const parsed = Number(match.slice(prefix.length));
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseOptionalNumberArg(args: string[], name: string): number | undefined {
    const prefix = `--${name}=`;
    const match = args.find((arg) => arg.startsWith(prefix));
    if (!match) return undefined;

    const parsed = Number(match.slice(prefix.length));
    return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

function parseProfile(args: string[]): ProcessCollectionProfile {
    const match = args.find((arg) => arg.startsWith('--profile='));
    if (!match) return DEFAULT_OPTIONS.profile;

    switch (match.slice('--profile='.length).toUpperCase()) {
        case 'FAST':
            return FAST_PROFILE;
        case 'STANDARD':
            return STANDARD_PROFILE;
        case 'SURVEILLANCE':
            return SURVEILLANCE_PROFILE;
        case 'FULL':
            return FULL_PROFILE;
        default:
            return DEFAULT_OPTIONS.profile;
    }
}

function parseScanLevel(args: string[]): ScriptSection[] {
    const match = args.find((arg) => arg.startsWith('--scan-level='));
    if (!match) return DEFAULT_OPTIONS.scanLevel;

    const level = match.slice('--scan-level='.length).toUpperCase();
    switch (level) {
        case 'FAST': {
            SCAN_LEVEL_MODE = 'LIGHT';
            return FAST_SCAN;
        }
        case 'STANDARD': {
            SCAN_LEVEL_MODE = 'STANDARD';
            return STANDARD_SCAN;
        }
        case 'SURVEILLANCE': {
            SCAN_LEVEL_MODE = 'SURVEILLANCE';
            return SURVEILLANCE_SCAN;
        }
        case 'FULL': {
            SCAN_LEVEL_MODE = 'FULL';
            return FULL_AUDIT;
        }
        default: {
            SCAN_LEVEL_MODE = 'FULL';
            // identity, telemetry, resources, trust, deep, network, disk, gpu, window, security, all
            const scanFields = resolveScanSections(
                level.split(',').map((field) => field.trim()),
            );

            if (scanFields.length === 0) {
                console.log(`[SCAN LEVEL] No valid scan fields found, defaulting...`);
                return DEFAULT_OPTIONS.scanLevel;
            } else {
                const profileAliases = aliasesForScriptSections(scanFields);

                if (profileAliases.length === 0) {
                    console.log(`[SCAN LEVEL] Scan fields produced no profile aliases, defaulting...`);
                    return DEFAULT_OPTIONS.scanLevel;
                }

                approveProcessCollectionFields(profileAliases);

                return scanFields;
            }
        }
    }
}

function parseArgs(args: string[]): CliOptions {
    const selectedMode = lookupTypeSelectionRule(
        args,
        ['LIGHT', 'STANDARD', 'SURVEILLANCE', 'FULL'] as PolicyEvaluationMode[],
        {ignoreCase: true}
    );
    const scanLevelMode = selectedMode
        ? selectedMode.toUpperCase() as PolicyEvaluationMode
        : DEFAULT_OPTIONS.scanLevelMode;

    return {
        intervalMs: parseNumberArg(args, 'interval', DEFAULT_OPTIONS.intervalMs),
        sampleWindowMs: parseNumberArg(args, 'sample-window', DEFAULT_OPTIONS.sampleWindowMs),
        cpuSpikePercent: parseNumberArg(args, 'cpu-spike', DEFAULT_OPTIONS.cpuSpikePercent!),
        memorySurgeMb: parseNumberArg(args, 'memory-surge', DEFAULT_OPTIONS.memorySurgeMb!),

        once: args.includes('--once'),
        clearScreen: !args.includes('--no-clear'),
        maxScans: parseOptionalNumberArg(args, 'max-scans'),

        profile: selectedMode ? MODE_TO_PROFILE[scanLevelMode] : parseProfile(args),
        scanLevel: selectedMode ? MODE_TO_SCAN_LEVEL[scanLevelMode] : parseScanLevel(args),

        requireAdmin: args.includes('--require-admin'),
        scanLevelMode: SCAN_LEVEL_MODE,
    };
}

function lookupTypeSelectionRule<const T extends readonly string[]>(cliArgs: readonly string[], selections: T, options: {
        fromIndex?: number;
        ignoreCase?: boolean;
    } = {},
): T[number] | undefined {
    const {fromIndex = 0, ignoreCase = false,} = options;

    const candidateArgs = cliArgs.slice(fromIndex);

    for (const selection of selections) {
        const expected = `--${selection}`;

        const matched = candidateArgs.some((arg) =>
            ignoreCase ? arg.toLowerCase() === expected.toLowerCase() : arg === expected,
        );

        if (matched) {
            return selection;
        }
    }

    return undefined;
}

/**
 * CLI application entrypoint for Task Sentinel Observer Mode.
 *
 * Responsibilities:
 * - Reads and parses command-line arguments from `process.argv`.
 * - Builds runtime configuration (scan cadence, thresholds, profiles, scan depth).
 * - Initializes in-memory user decision rules.
 * - Constructs the `ProcessCollector`, which gathers live process snapshots.
 * - Delegates execution to `runObserver(...)`, the continuous scan loop.
 *
 * This function intentionally owns bootstrap concerns only.
 * Process classification, policy evaluation, and scan rendering are handled
 * inside the observer runtime layer.
 *
 * Flow:
 * 1. Parse CLI args into strongly-typed options.
 * 2. Create user rules ledger (currently in-memory).
 * 3. Create ProcessCollector with selected profile + sampling window.
 * 4. Start observer runtime using collector + rules + options.
 *
 * Example:
 * `node main.js --fast --interval=8000`
 *
 * Supported notable flags:
 * - `--once`              Run one scan then exit.
 * - `--fast`              Uses SURVEILLANCE profile + FAST scan level.
 * - `--interval=<ms>`     Delay between scans.
 * - `--max-scans=<n>`     Stop after n scans.
 * - `--profile=FULL`
 * - `--scan-level=FULL`
 *
 * Exit Behavior:
 * - Resolves when observer loop ends normally.
 * - Errors should be handled by the caller:
 *
 * `main().catch(...)`
 *
 * Future Expansion:
 * - Load rules from SQL ledger / encrypted store
 * - Attach UI mode
 * - JSON export mode
 * - Auto-action enforcement mode
 * - Threat intelligence integrations
 */
async function main(): Promise<void> {
    const options = parseArgs(process.argv.slice(2));

    const rules: UserDecisionRule[] = [
        {
            ruleId: 'usr_rule_realplayer_auto_kill',
            name: 'Kill RealPlayer background process',
            targetPattern: '.+\\\\\\\\downloader2\\.exe$',
            targetField: 'executionPath',
            matchType: 'REGEX',
            decision: 'AUTO_KILL',
            constraintType: 'ALWAYS_ACTIVE',
            enabled: true,
            expirationEpochMs: null,
            userNotes: 'RealPlayer background bloatware. Kill on sight.',
        },
        {
            ruleId: 'usr_rule_node_monitor_high_cpu',
            name: 'Monitor node only when resource-heavy',
            target: {
                executableName: 'node.exe',
                domain: 'DEV_RUNTIME',
            },
            decision: 'MONITOR',
            constraintType: 'RESOURCE_CAPPING',
            resourceLimits: {
                cpuPercent: 35,
                memoryMb: 2048,
            },
            enabled: true,
            expirationEpochMs: null,
        },
        {
            ruleId: 'usr_rule_unsigned_temp_requires_confirmation',
            name: 'Confirm unsigned suspicious temp executables',
            target: {
                activeFlags: ['UNSIGNED', 'SUSPICIOUS_PATH'],
            },
            decision: 'REQUIRE_CONFIRMATION',
            constraintType: 'ALWAYS_ACTIVE',
            enabled: true,
            expirationEpochMs: null,
        },
    ];
    const collector = new ProcessCollector({
        sampleWindowMs: options.sampleWindowMs,
        logicalCpuCount: 6,
        profile: options.profile,
    });

    await runObserver({
        collector,
        rules,
        options,
    });
}

main().catch((error) => {
    console.error('[OBSERVER FATAL]', error);
    process.exitCode = 1;
});