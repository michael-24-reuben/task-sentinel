// Caution: Save the real bin command for when the CLI package is closer to release
// #!/usr/bin/env tsx

import {stringifyWithInlineNodes, UserDecisionRule} from '@task-sentinel/shared';
import {ProcessCollector,} from '@task-sentinel/collector';
import {ObserverPolicyEvaluatedContext, runObserver,} from './runtime/observer.js';
import {resolveRuntimeArgs} from "./args/resolveRuntimeArgs.js";
import {parseAndRun} from './commands/completionCommand.js';
import {appendFile} from "node:fs/promises";

const now = new Date().toISOString().replace(/[:.]/g, 'T');
const outputFile = `.out/out-${now}.log`;

export async function writeJsonlScanLog(
    {
        scanDurationMs,
        previousScan,
        currentScan,
        policyEvaluations,
        options,
    }: ObserverPolicyEvaluatedContext): Promise<void> {
    const currentTime = new Date().toLocaleTimeString();

    const logElements = [
        `[${currentTime}] TASK SENTINEL — LIVE OBSERVER`,
        `[${currentTime}] Scan duration: ${scanDurationMs}ms`,
        `[${currentTime}] Processes scanned: Previous=${previousScan.length} | Current=${currentScan.length} | Changed=${policyEvaluations.length}`,
    ];

    // Finish all slow/non-visual work before clearing the current console.
    const compactJson = stringifyWithInlineNodes(
        policyEvaluations,
        [
            'classification',
            'identity',
            'events',
            'telemetry',
            'network',
            'resources',
            'lifecycle',
            'window',
            'trust',
            'io',
            'reasons',
            'activeFlags',
        ],
        2,
    );

    await appendFile(
        outputFile,
        [
            '',
            '---',
            '',
            ...logElements,
            '',
            '```json',
            compactJson,
            '```',
            '',
        ].join('\n'),
        'utf8',
    );

    // Clear only when the next loop output is ready to be printed.
    if (options.enableLogging && options.clearScreen) {
        console.clear();
    }

    if (options.enableLogging) {
        console.log(logElements.join('\n'));
    }
}


/**
 * CLI application entrypoint for Task Sentinel Observer Mode.
 *
 * Responsibilities:
 * ...
 *
 * Flow:
 * ...
 *
 * Example:
 * ```
 * ...
 * ```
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
    let args = process.argv.slice(2);

    const options = resolveRuntimeArgs(args);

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

    await runObserver(
        {collector, rules, options,},
        async (event) => {
            await writeJsonlScanLog(event);
            // await printHumanObserverLog(event);
        });
}

main().catch((error) => {
    console.error('[OBSERVER FATAL]', error);
    process.exitCode = 1;
});
