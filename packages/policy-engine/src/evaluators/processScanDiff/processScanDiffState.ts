import { ActiveProcessSnapshot, ProcessEvent } from "@task-sentinel/shared";
import { ProcessScanDiffState, SnapshotIndex } from "./processScanDiff.types.js";
import { snapshotToHistoryEntry } from "./telemetryHistory.js";

export function createProcessScanDiffState(): ProcessScanDiffState {
    return {
        telemetryHistoryByIdentity: new Map(),
        ghostConsecutiveByIdentity: new Map(),
        restartEpochsByIdentity: new Map(),
    };
}

export function recordRestart(state: ProcessScanDiffState, identityKey: string, observedAtEpochMs: number, windowMs: number): void {
    const existing = state.restartEpochsByIdentity.get(identityKey) ?? [];
    const next = [...existing, observedAtEpochMs].filter((epochMs) => observedAtEpochMs - epochMs <= windowMs);
    state.restartEpochsByIdentity.set(identityKey, next);
}

export function updateStateForSnapshot(
    state: ProcessScanDiffState,
    snapshot: ActiveProcessSnapshot,
    events: ProcessEvent[],
    limit: number,
    identityKey: string,
): void {
    const history = state.telemetryHistoryByIdentity.get(identityKey) ?? [];
    const next = [...history, snapshotToHistoryEntry(snapshot, events)].slice(-Math.max(0, limit));

    state.telemetryHistoryByIdentity.set(identityKey, next);

    const flags = new Set(snapshot.classification.activeFlags.map(String));
    const previousGhostCount = state.ghostConsecutiveByIdentity.get(identityKey) ?? 0;
    state.ghostConsecutiveByIdentity.set(identityKey, flags.has('GHOST_PROCESS') ? previousGhostCount + 1 : 0);
}

export function pruneState(state: ProcessScanDiffState, currentIndex: SnapshotIndex, historyLimit: number): void {
    const currentIdentityKeys = new Set(currentIndex.byIdentity.keys());

    for (const [identityKey, history] of state.telemetryHistoryByIdentity.entries()) {
        if (currentIdentityKeys.has(identityKey)) {
            state.telemetryHistoryByIdentity.set(identityKey, history.slice(-Math.max(0, historyLimit)));
            continue;
        }

        // Keep a small amount of recent exited-process context for restart matching/noise suppression.
        state.telemetryHistoryByIdentity.set(identityKey, history.slice(-1));
    }

    for (const [identityKey, count] of state.ghostConsecutiveByIdentity.entries()) {
        if (!currentIdentityKeys.has(identityKey) && count === 0) {
            state.ghostConsecutiveByIdentity.delete(identityKey);
        }
    }
}

