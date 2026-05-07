import { ActiveProcessSnapshot, ProcessEvent } from "@task-sentinel/shared";
import { ProcessScanDiffState, ResolvedProcessEventThresholds, SnapshotIndex, MatchedPrior } from "./processScanDiff.types.js";
import { scoreProcessChange, scoreSuspiciousBinary } from "./eventScoring.js";
import { getNetworkTotal, getConnectionCount } from "./telemetryUtils.js";
import { isOrphaned, isGhostProcess } from "./lifecycleDetectors.js";
import { POLICY_EVENTS } from "./processScanDiff.defaults.js";

export function detectCurrentProcessEvents(args: {
    snapshot: ActiveProcessSnapshot;
    prior?: ActiveProcessSnapshot;
    matchedBy: MatchedPrior['matchedBy'];
    previousIndex: SnapshotIndex;
    currentIndex: SnapshotIndex;
    thresholds: ResolvedProcessEventThresholds;
    state: ProcessScanDiffState;
    identityKey: string;
}): ProcessEvent[] {
    const {snapshot, prior, matchedBy, previousIndex, currentIndex, thresholds, state, identityKey} = args;
    const events = new Set<ProcessEvent>();

    if (!prior) {
        events.add('PROCESS_STARTED');

        if (scoreSuspiciousBinary(snapshot) >= thresholds.NEW_SUSPICIOUS_BINARY) {
            events.add('NEW_SUSPICIOUS_BINARY');
        }
    }

    if (prior) {
        const cpuDelta = snapshot.telemetry.cpuPercent - prior.telemetry.cpuPercent;
        const memoryDelta = snapshot.telemetry.memoryMb - prior.telemetry.memoryMb;
        const networkDelta = getNetworkTotal(snapshot.telemetry) - getNetworkTotal(prior.telemetry);
        const connectionDelta = getConnectionCount(snapshot.telemetry) - getConnectionCount(prior.telemetry);
        const changeScore = scoreProcessChange(snapshot, prior, matchedBy);

        if (matchedBy === 'IDENTITY' && prior.identity.pid !== snapshot.identity.pid) {
            events.add('PROCESS_STARTED');
            events.add('PROCESS_CHANGED');
        }

        if (cpuDelta >= thresholds.CPU_SPIKE) events.add('CPU_SPIKE');
        if (memoryDelta >= thresholds.RAM_SPIKE) events.add('RAM_SPIKE');

        if (networkDelta >= thresholds.NETWORK_SPIKE || connectionDelta >= thresholds.NETWORK_SPIKE) {
            events.add('NETWORK_SPIKE');
        }

        if (changeScore >= thresholds.PROCESS_CHANGED) {
            events.add('PROCESS_CHANGED');
        }
    }

    if (isOrphaned(snapshot, prior, currentIndex, previousIndex, thresholds.ORPHAN_DETECTED)) {
        events.add('ORPHAN_DETECTED');
    }

    if (isGhostProcess(snapshot, state, identityKey, thresholds.GHOST_PROCESS)) {
        events.add('GHOST_PROCESS');
    }

    for (const policyEvent of POLICY_EVENTS) {
        events.delete(policyEvent);
    }

    return [...events];
}

