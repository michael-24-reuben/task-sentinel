import { ActiveProcessSnapshot } from "@task-sentinel/shared";
import { SnapshotIndex } from "./processScanDiff.types.js";
import { makeProcessIdentityKey } from "./processIdentityKey.js";

export function createSnapshotIndex(snapshots: Iterable<ActiveProcessSnapshot>): SnapshotIndex {
    const byPid = new Map<number, ActiveProcessSnapshot>();
    const byIdentity = new Map<string, ActiveProcessSnapshot[]>();

    for (const snapshot of snapshots) {
        byPid.set(snapshot.identity.pid, snapshot);

        const identityKey = makeProcessIdentityKey(snapshot.identity);
        const group = byIdentity.get(identityKey) ?? [];
        group.push(snapshot);
        byIdentity.set(identityKey, group);
    }

    return {byPid, byIdentity};
}

