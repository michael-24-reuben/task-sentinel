import {ActiveProcessSnapshot, DEFAULT_PROCESS_EVENT_THRESHOLDS} from '@task-sentinel/shared';
import {initAccessPrivilegeValidator} from '@task-sentinel/collector';
import {DEFAULT_RESOURCE_THRESHOLDS, ProcessClassifier} from '@task-sentinel/classifier';
import {createProcessScanDiffState, DEFAULT_SAFETY_BOUNDARIES, evaluateProcessScanDiff, PolicyEngine, PolicyEvaluationMode} from "@task-sentinel/policy-engine";
import {ObserverRuntimeConfig} from "../types/observerRuntime.js";
import {ParsedLogTemplate, PolicyEvaluationLogRenderer, PolicyEvaluationLogTemplateFile} from "@task-sentinel/ledger";

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface ObserverPolicyEvaluatedContext {
    startedAt: number;
    scanDurationMs: number;
    scanCount: number;
    previousScan: ActiveProcessSnapshot[];
    currentScan: ActiveProcessSnapshot[];
    policyEvaluations: ReturnType<PolicyEngine['evaluateMany']>;
    options: ObserverRuntimeConfig['options'];
}

export type OnPolicyEvaluated = (context: ObserverPolicyEvaluatedContext,) => Promise<void> | void;

let policyEvaluationQueue: Promise<void> = Promise.resolve();

const logTemplates = new Map<PolicyEvaluationMode, ParsedLogTemplate>();

async function getLogTemplate(mode: PolicyEvaluationMode,): Promise<ParsedLogTemplate> {
    const cached = logTemplates.get(mode);

    if (cached) {
        return cached;
    }

    const logSchemaPath =
        `apps/observer-cli/src/logging/templates/human.${mode.toLowerCase()}.logfmt`;

    const loaded = await PolicyEvaluationLogTemplateFile.load(logSchemaPath);
    logTemplates.set(mode, loaded);

    return loaded;
}

export async function defaultOnPolicyEvaluated(
    {
        scanDurationMs,
        previousScan,
        currentScan,
        policyEvaluations,
        options,
    }: ObserverPolicyEvaluatedContext): Promise<void> {
    try {
        const currentTime = new Date().toLocaleTimeString();

        const template = await getLogTemplate(options.scanLevelMode);
        const renderer = new PolicyEvaluationLogRenderer();

        const logElements = [
            `[${currentTime}] TASK SENTINEL — LIVE OBSERVER`,
            `[${currentTime}] Scan duration: ${scanDurationMs}ms`,
            `[${currentTime}] Processes scanned: Previous=${previousScan.length} | Current=${currentScan.length} | Changed=${policyEvaluations.length}`,
            '',
            ...policyEvaluations.map((evaluation) =>
                renderer.render(template, evaluation),
            ),
        ];

        // Clear only when the next loop output is ready to be printed.
        if (options.enableLogging && options.clearScreen) {
            console.clear();
        }

        if (options.enableLogging) {
            console.log(logElements.join('\n\n'));
        }
    } catch (error) {
        console.error('[Observer] Error rendering policy evaluations:', error);
    }
}


export async function runObserver(
    config: ObserverRuntimeConfig,
    onPolicyEvaluated: OnPolicyEvaluated = defaultOnPolicyEvaluated,
): Promise<void> {
    const {
        collector,
        rules,
        options,
        classifier = new ProcessClassifier(),
    } = config;

    const osValidator = await initAccessPrivilegeValidator();
    const privilegeStatus = await osValidator.validate();

    if (!privilegeStatus.isAdmin) {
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

    while (!options.maxScans || scanCount < options.maxScans) {
        const startedAt = Date.now();

        // Reset scanContext for this iteration. Do not register callback here.
        scanContext = {
            classifiedSnapshots: [],
            pendingEvaluations: [],
        };

        await collector.collect(options.scanLevel);
        await Promise.all(scanContext.pendingEvaluations);

        const classifiedSnapshots = scanContext.classifiedSnapshots;

        if (scanCount === 0 && classifiedSnapshots.length > 0) {
            console.log('[DEBUG] First scan - sample of process PIDs:');
            console.log(classifiedSnapshots.slice(0, 10).map((process) => ({
                pid: process.identity.pid,
                name: process.identity.executableName,
                identity: `${process.identity.pid}::${process.identity.executableName}`,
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

        const policyEvaluationContext: ObserverPolicyEvaluatedContext = {
            startedAt,
            scanDurationMs,
            scanCount,
            previousScan,
            currentScan: classifiedSnapshots,
            policyEvaluations,
            options,
        };

        console.log(`[Observer] Scan #${scanCount} completed in ${scanDurationMs}ms. Evaluations: ${policyEvaluations.length}`);
        console.log(`Running evaluation context as '${options.policyEvaluationDispatch}'`)
        if (options.policyEvaluationDispatch === 'detached') {
            policyEvaluationQueue = policyEvaluationQueue
                .then(() => onPolicyEvaluated(policyEvaluationContext))
                .catch((error) => {
                    console.error('[Observer] onPolicyEvaluated failed:', error);
                });
        } else {
            await onPolicyEvaluated(policyEvaluationContext);
        }

        previousScan = classifiedSnapshots;
        scanContext = null;
        scanCount += 1;

        if (options.once || options.maxScans === scanCount) {
            break;
        }

        await sleep(options.intervalMs);
    }
}

