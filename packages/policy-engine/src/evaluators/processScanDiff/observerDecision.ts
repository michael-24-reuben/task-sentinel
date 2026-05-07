import {ActiveProcessSnapshot, ProcessEvent} from "@task-sentinel/shared";
import {PolicyEvaluationAction, ScanDiffSeverity} from "../../types.js";

export function getSeverity(snapshot: ActiveProcessSnapshot, events: ProcessEvent[]): ScanDiffSeverity {
    const flags = new Set(snapshot.classification.activeFlags.map(String));

    if (events.includes('NEW_SUSPICIOUS_BINARY') || flags.has('POLICY_VIOLATION')) return 'CRITICAL';
    if (events.includes('GHOST_PROCESS') || events.includes('ORPHAN_DETECTED')) return 'HIGH';
    if (events.includes('CPU_SPIKE') || events.includes('RAM_SPIKE') || events.includes('NETWORK_SPIKE')) return 'MEDIUM';
    if (events.length > 0) return 'LOW';

    return 'LOW';
}

export function getObserverAction(events: ProcessEvent[], severity: ScanDiffSeverity): PolicyEvaluationAction {
    if (events.length === 0) return 'OBSERVE';
    if (severity === 'CRITICAL') return 'REQUIRE_CONFIRMATION';
    if (severity === 'HIGH' || severity === 'MEDIUM') return 'NOTIFY';
    return 'OBSERVE';
}

export function createReasons(events: ProcessEvent[], snapshot: ActiveProcessSnapshot, prior?: ActiveProcessSnapshot): string[] {
    if (events.length === 0) return ['No scan-diff events detected. Observer mode only.'];

    return events.map((event) => {
        switch (event) {
            case 'PROCESS_STARTED':
                return prior && prior.identity.pid !== snapshot.identity.pid
                    ? `${snapshot.identity.executableName} restarted with a new PID (${prior.identity.pid} -> ${snapshot.identity.pid}).`
                    : `${snapshot.identity.executableName} appeared in the current scan.`;
            case 'PROCESS_EXITED':
                return `${snapshot.identity.executableName} exited since the previous scan.`;
            case 'CPU_SPIKE':
                return `${snapshot.identity.executableName} crossed the CPU spike threshold.`;
            case 'RAM_SPIKE':
                return `${snapshot.identity.executableName} crossed the RAM spike threshold.`;
            case 'NETWORK_SPIKE':
                return `${snapshot.identity.executableName} crossed the network activity threshold.`;
            case 'PROCESS_CHANGED':
                return `${snapshot.identity.executableName} changed PID, parent, command, path, hash, or signature signals.`;
            case 'NEW_SUSPICIOUS_BINARY':
                return `${snapshot.identity.executableName} is newly observed and has suspicious trust or behavior signals.`;
            case 'ORPHAN_DETECTED':
                return `${snapshot.identity.executableName} appears to be running after its parent process exited.`;
            case 'GHOST_PROCESS':
                return `${snapshot.identity.executableName} repeatedly matches ghost-process behavior.`;
            case 'POLICY_MATCHED':
            case 'ACTION_RECOMMENDED':
            case 'ACTION_TAKEN':
                return `${event} is reserved for the policy/action engine.`;
            default:
                return `${snapshot.identity.executableName} triggered ${event}.`;
        }
    });
}

