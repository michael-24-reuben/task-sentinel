import {
    ActiveProcessSnapshot, DEFAULT_PROCESS_EVENT_THRESHOLDS, stringifyWithInlineNodes,
    UserDecisionRule
} from '@task-sentinel/shared';
import {initAccessPrivilegeValidator, ProcessCollector, ScriptSection} from '@task-sentinel/collector';
import {DEFAULT_RESOURCE_THRESHOLDS, ProcessClassifier} from '@task-sentinel/classifier';
import {createProcessScanDiffState, DEFAULT_SAFETY_BOUNDARIES, evaluateProcessScanDiff, PolicyEngine, PolicyEvaluationMode} from "@task-sentinel/policy-engine";
import { appendFile } from 'node:fs/promises';

export interface ObserverRuntimeOptions {
    intervalMs: number;
    once: boolean;
    clearScreen: boolean;
    maxScans?: number;
    scanLevel: ScriptSection[];
    scanLevelMode: PolicyEvaluationMode;
    cpuSpikePercent?: number;
    memorySurgeMb?: number;

    requireAdmin?: boolean;
    enableLogging?: boolean;
}

export interface ObserverRuntimeConfig {
    collector: ProcessCollector;
    rules: UserDecisionRule[];
    options: ObserverRuntimeOptions;
    classifier?: ProcessClassifier;
}

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}


export async function runObserver(config: ObserverRuntimeConfig): Promise<void> {
    const {
        collector,
        rules,
        options,
        classifier = new ProcessClassifier(),
    } = config;

    const osValidator = await initAccessPrivilegeValidator();
    const privilegeStatus = await osValidator.validate();
    if (!privilegeStatus.isAdmin) {
        console.log("IsAdmin: false");
        console.warn(privilegeStatus.warnings.join("\n\n"));
        if (options.requireAdmin) {
            throw new Error(
                "Observer requires Administrator privileges when started with --require-admin. " +
                "Restart the terminal or IDE as Administrator and try again.",
            );
        }
    }


    const scanDiffState = createProcessScanDiffState();
    let scanCount = 0;
    let scanContext: {
        classifiedSnapshots: ActiveProcessSnapshot[];
        pendingEvaluations: Promise<void>[];
    } | null = null;

    // IMPORTANT: Register callback ONCE outside the loop to avoid duplicate listeners accumulating.
    collector.onSnapshotMapped((snapshot) => {
        if (!scanContext) return;

        const task = (async () => {
            const classified = classifier.classify(snapshot, {
                resourceThresholds: DEFAULT_RESOURCE_THRESHOLDS,
            });

            scanContext!.classifiedSnapshots.push(classified);
        })();

        scanContext.pendingEvaluations.push(task);
        return task;
    });

    let previousScan: ActiveProcessSnapshot[] = [];

    const now = new Date().toISOString().replace(/[:.]/g, 'T');
    const outputFile = `.out/out-${now}.log`;
    while (!options.maxScans || scanCount < options.maxScans) {
        const startedAt = Date.now();

        // Reset scanContext for this iteration (do not register callback here)
        scanContext = {
            classifiedSnapshots: [],
            pendingEvaluations: [],
        };

        await collector.collect(options.scanLevel);
        await Promise.all(scanContext.pendingEvaluations);

        const classifiedSnapshots = scanContext.classifiedSnapshots;

        if (scanCount === 0 && classifiedSnapshots.length > 0) {
            console.log('[DEBUG] First scan - sample of process PIDs:');
            console.log(classifiedSnapshots.slice(0, 10).map(p => ({
                pid: p.identity.pid,
                name: p.identity.executableName,
                identity: `${p.identity.pid}::${p.identity.executableName}`,
            })));
        }

        const scanEvaluations = evaluateProcessScanDiff(previousScan, classifiedSnapshots, {
            mode: options.scanLevelMode,
            thresholds: DEFAULT_PROCESS_EVENT_THRESHOLDS,
            telemetryHistoryLimit: 5,
            state: scanDiffState,
            emitUnchanged: false,
        });

        const snapshotLookup = new Map(
            classifiedSnapshots.map((snapshot) => [
                snapshot.identity.pid,
                snapshot,
            ]),
        );

        const policyEngine = new PolicyEngine();

        const policyEvaluations = policyEngine.evaluateMany(scanEvaluations, {
            rules,
            snapshotLookup,
            safetyBoundaries: DEFAULT_SAFETY_BOUNDARIES,
        });

        const scanDurationMs = Date.now() - startedAt;

        let currentTime = new Date().toLocaleTimeString();
        let logElements = [`[${currentTime}] TASK SENTINEL — LIVE OBSERVER`,
            `[${currentTime}] Scan duration: ${scanDurationMs}ms`,
            `[${currentTime}] Processes scanned: Previous=${previousScan.length} | Current=${classifiedSnapshots.length} | Changed=${policyEvaluations.length}`];

        // Finish all slow/non-visual work before clearing the current console.
        const compactJson = stringifyWithInlineNodes(
            policyEvaluations,
            [
                'telemetry',
                'resources',
                'trust',
                'reasons',
                'activeFlags',
            ],
            2,
        );
        await appendFile(
            outputFile,
            [
                '', '---', '',
                ...logElements,
                '',

                '```json',
                compactJson,
                '```', '',
            ].join('\n'),
            'utf8',
        );

        // Clear only when the next loop output is ready to be printed.
        if (options.clearScreen) {
            console.clear();
        }

        console.log(logElements.join('\n'));
        previousScan = classifiedSnapshots;
        scanContext = null;
        scanCount += 1;

        if (options.once || options.maxScans === scanCount) {
            break;
        }

        await sleep(options.intervalMs);
    }
}
