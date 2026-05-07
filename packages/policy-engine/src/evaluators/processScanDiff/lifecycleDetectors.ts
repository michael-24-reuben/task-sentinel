import { ActiveProcessSnapshot, ProcessIdentitySnapshot } from "@task-sentinel/shared";
import { ProcessScanDiffState, SnapshotIndex } from "./processScanDiff.types.js";

export function isOrphaned(
    snapshot: ActiveProcessSnapshot,
    prior: ActiveProcessSnapshot | undefined,
    currentIndex: SnapshotIndex,
    previousIndex: SnapshotIndex,
    gracePeriodMs: number,
): boolean {
    if (!snapshot.identity.parentPid) return false;
    if (currentIndex.byPid.has(snapshot.identity.parentPid)) return false;

    const parentPreviouslyExisted = previousIndex.byPid.has(snapshot.identity.parentPid);
    const elapsedMs = prior ? snapshot.observedAtEpochMs - prior.observedAtEpochMs : 0;

    return parentPreviouslyExisted && elapsedMs >= gracePeriodMs;
}

export function isGhostProcess(
    snapshot: ActiveProcessSnapshot,
    state: ProcessScanDiffState,
    identityKey: string,
    requiredScans: number,
): boolean {
    const flags = new Set(snapshot.classification.activeFlags.map(String));
    if (!flags.has('GHOST_PROCESS')) return false;
    if (requiredScans <= 1) return true;

    const previousCount = state.ghostConsecutiveByIdentity.get(identityKey) ?? 0;
    return previousCount + 1 >= requiredScans;
}

export function markExited(snapshot: ActiveProcessSnapshot): ActiveProcessSnapshot {
    return {
        ...snapshot,
        identity: {
            ...snapshot.identity,
            state: 'EXITED' as ProcessIdentitySnapshot['state'],
        }
    };
}

