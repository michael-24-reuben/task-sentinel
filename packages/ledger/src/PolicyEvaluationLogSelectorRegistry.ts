import {LogTemplateError} from "./error/LogTemplateError.js";
import type {PolicyEvaluationResult} from "@task-sentinel/policy-engine";
import {isFull, isStandardOrHigher, isSurveillanceOrFull} from "./utils.js";

type Primitive = string | number | boolean | null | undefined;
export type SelectorValue = Primitive | Primitive[] | object | object[];
type SelectorResolver = (evaluation: PolicyEvaluationResult) => SelectorValue;

export class PolicyEvaluationLogSelectorRegistry {
    private readonly selectors = new Map<string, SelectorResolver>();

    static default(): PolicyEvaluationLogSelectorRegistry {
        return new PolicyEvaluationLogSelectorRegistry()
            .registerCommonSelectors()
            .registerLightSelectors()
            .registerStandardSelectors()
            .registerSurveillanceSelectors()
            .registerFullSelectors();
    }

    register(selector: string, resolver: SelectorResolver): this {
        if (isForbiddenSelector(selector)) {
            throw new LogTemplateError(
                `Cannot register forbidden selector "${selector}".`,
            );
        }

        this.selectors.set(selector, resolver);
        return this;
    }

    resolve(
        selector: string,
        evaluation: PolicyEvaluationResult,
    ): SelectorValue {
        const resolver = this.selectors.get(selector);

        if (!resolver) {
            throw new LogTemplateError(
                `Unknown log selector "${selector}". Use <@raw.path> only for explicit raw-path access.`,
            );
        }

        return resolver(evaluation);
    }

    private registerCommonSelectors(): this {
        return this
            .register('mode', (e) => e.mode)
            .register('severity', (e) => e.severity)
            .register('action', (e) => e.action)
            .register('safeToAutoAct', (e) => e.safeToAutoAct)
            .register('events', (e) => e.events)
            .register('reasons', (e) => e.reasons)
            .register('matchedRuleIds', (e) => e.matchedRuleIds);
    }

    private registerLightSelectors(): this {
        return this
            .register('observedAtEpochMs', (e) => e.process.observedAtEpochMs)
            .register('pid', (e) => e.process.identity.pid)
            .register('executableName', (e) => e.process.identity.executableName)
            .register('state', (e) => e.process.identity.state)
            .register('cpuPercent', (e) => e.process.telemetry.cpuPercent)
            .register('memoryMb', (e) => e.process.telemetry.memoryMb)
            .register('threads', (e) => e.process.telemetry.threads)
            .register('handles', (e) => e.process.telemetry.handles)
            .register('activeFlags', (e) => e.process.classification.activeFlags);
    }

    private registerStandardSelectors(): this {
        return this
            .register('parentPid', (e) =>
                isStandardOrHigher(e) ? e.process.identity.parentPid : undefined,
            )
            .register('executionPath', (e) =>
                isStandardOrHigher(e) ? e.process.identity.executionPath : undefined,
            )
            .register('commandLine', (e) =>
                isStandardOrHigher(e) ? e.process.identity.commandLine : undefined,
            )

            .register('cpuSeconds', (e) =>
                isStandardOrHigher(e) ? e.process.resources.cpuSeconds : undefined,
            )
            .register('currentMb', (e) =>
                isStandardOrHigher(e) ? e.process.resources.memory.currentMb : undefined,
            )
            .register('workingSetMb', (e) =>
                isStandardOrHigher(e) ? e.process.resources.memory.workingSetMb : undefined,
            )
            .register('privateMemoryMb', (e) =>
                isStandardOrHigher(e) ? e.process.resources.memory.privateMemoryMb : undefined,
            )
            .register('virtualMemoryMb', (e) =>
                isStandardOrHigher(e) ? e.process.resources.memory.virtualMemoryMb : undefined,
            )

            .register('readBytes', (e) =>
                isStandardOrHigher(e) ? e.process.resources.disk.readBytes : undefined,
            )
            .register('writeBytes', (e) =>
                isStandardOrHigher(e) ? e.process.resources.disk.writeBytes : undefined,
            )

            .register('readBytesPerSecond', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.disk.readBytesPerSecond : undefined,
            )
            .register('writeBytesPerSecond', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.disk.writeBytesPerSecond : undefined,
            )
            .register('totalBytesPerSecond', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.disk.totalBytesPerSecond : undefined,
            )

            .register('receiveBytesPerSecond', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.network.receiveBytesPerSecond : undefined,
            )
            .register('sendBytesPerSecond', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.network.sendBytesPerSecond : undefined,
            )
            .register('networkTotalBytesPerSecond', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.network.totalBytesPerSecond : undefined,
            )
            .register('connectionCount', (e) =>
                isStandardOrHigher(e) ? e.process.telemetry.network.connectionCount : undefined,
            )

            .register('startTime', (e) =>
                isStandardOrHigher(e) ? e.process.lifecycle?.startTime : undefined,
            )
            .register('uptimeSeconds', (e) =>
                isStandardOrHigher(e) ? e.process.lifecycle?.uptimeSeconds : undefined,
            )

            .register('hasVisibleWindow', (e) =>
                isStandardOrHigher(e) ? e.process.window?.hasVisibleWindow : undefined,
            )
            .register('title', (e) =>
                isStandardOrHigher(e) ? e.process.window?.title : undefined,
            )

            .register('vitality', (e) =>
                isStandardOrHigher(e) ? e.process.classification.vitality : undefined,
            )
            .register('domain', (e) =>
                isStandardOrHigher(e) ? e.process.classification.domain : undefined,
            );
    }

    private registerSurveillanceSelectors(): this {
        return this
            .register('user', (e) =>
                isSurveillanceOrFull(e) ? e.process.identity.user : undefined,
            )

            .register('trustScore', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.score : undefined,
            )
            .register('sha256', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.file?.sha256 : undefined,
            )
            .register('knownPath', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.path?.known : undefined,
            )
            .register('pathValue', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.path?.value : undefined,
            )
            .register('signed', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.signature?.signed : undefined,
            )
            .register('signatureValid', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.signature?.valid : undefined,
            )
            .register('signaturePublisher', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.signature?.publisher : undefined,
            )
            .register('metadataPublisher', (e) =>
                isSurveillanceOrFull(e) ? e.process.trust?.metadata?.publisher : undefined,
            )
            .register('trustReasons', (e) => {
                if (!isSurveillanceOrFull(e)) {
                    return undefined;
                }

                if (e.mode === 'SURVEILLANCE') {
                    return e.process.trust?.reasons ?? e.evidence.trustReasons;
                }

                return e.process.trust?.reasons ?? e.evidence.trust?.reasons;
            })

            .register('tcpConnectionCount', (e) =>
                isSurveillanceOrFull(e) ? e.process.network?.tcpConnectionCount : undefined,
            )
            .register('listeningPortCount', (e) =>
                isSurveillanceOrFull(e) ? e.process.network?.listeningPortCount : undefined,
            )
            .register('establishedConnectionCount', (e) =>
                isSurveillanceOrFull(e) ? e.process.network?.establishedConnectionCount : undefined,
            )

            .register('suspiciousFlags', (e) =>
                e.mode === 'SURVEILLANCE' ? e.evidence.suspiciousFlags : undefined,
            )
            .register('policyNotes', (e) =>
                e.mode === 'SURVEILLANCE' ? e.evidence.policyNotes : undefined,
            );
    }

    private registerFullSelectors(): this {
        return this
            .register('gpuUsagePercent', (e) =>
                isFull(e) ? e.process.telemetry.gpu.usagePercent : undefined,
            )
            .register('gpuDedicatedMemoryMb', (e) =>
                isFull(e) ? e.process.telemetry.gpu.dedicatedMemoryMb : undefined,
            )
            .register('gpuSharedMemoryMb', (e) =>
                isFull(e) ? e.process.telemetry.gpu.sharedMemoryMb : undefined,
            )
            .register('gpuEngine', (e) =>
                isFull(e) ? e.process.telemetry.gpu.engine : undefined,
            )

            .register('priorityClass', (e) =>
                isFull(e) ? e.process.lifecycle?.priorityClass : undefined,
            )

            .register('readOperationsCount', (e) =>
                isFull(e) ? e.evidence.io?.readOperationsCount ?? e.process.io?.readOperationsCount : undefined,
            )
            .register('writeOperationsCount', (e) =>
                isFull(e) ? e.evidence.io?.writeOperationsCount ?? e.process.io?.writeOperationsCount : undefined,
            )

            .register('parentExecutableName', (e) =>
                isFull(e) ? e.evidence.parent?.identity.executableName : undefined,
            )
            .register('parentPidFromEvidence', (e) =>
                isFull(e) ? e.evidence.parent?.identity.pid : undefined,
            )
            .register('childCount', (e) =>
                isFull(e) ? e.evidence.children?.length ?? 0 : undefined,
            )

            .register('evidenceConnectionCount', (e) =>
                isFull(e) ? e.evidence.network?.connectionCount : undefined,
            )
            .register('evidenceTrustScore', (e) =>
                isFull(e) ? e.evidence.trust?.score : undefined,
            );
    }
}

export function isForbiddenSelector(selector: string): boolean {
    return selector
        .toLowerCase()
        .split('.')
        .some((part) => part === 'telemetryhistory');
}