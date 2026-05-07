import { ActiveProcessSnapshot } from "@task-sentinel/shared";
import { SnapshotIndex, MatchedPrior } from "./processScanDiff.types.js";
import { makeProcessIdentityKey } from "./processIdentityKey.js";
import { normalizeIdentityPart } from "./normalization.js";

export function findBestPrior(
    snapshot: ActiveProcessSnapshot,
    previousIndex: SnapshotIndex,
    matchedPreviousPids: Set<number>,
): MatchedPrior {
    const pidMatch = previousIndex.byPid.get(snapshot.identity.pid);
    if (pidMatch && !matchedPreviousPids.has(pidMatch.identity.pid)) {
        return {prior: pidMatch, matchedBy: 'PID'};
    }

    const identityKey = makeProcessIdentityKey(snapshot.identity);
    const candidates = (previousIndex.byIdentity.get(identityKey) ?? []).filter((candidate) => !matchedPreviousPids.has(candidate.identity.pid));

    if (candidates.length === 0) return {matchedBy: 'NONE'};

    const best = candidates
        .map((candidate) => ({candidate, score: scorePriorCandidate(snapshot, candidate)}))
        .sort((a, b) => b.score - a.score)[0]?.candidate;

    return best ? {prior: best, matchedBy: 'IDENTITY'} : {matchedBy: 'NONE'};
}

export function scorePriorCandidate(snapshot: ActiveProcessSnapshot, prior: ActiveProcessSnapshot): number {
    let score = 0;

    if ((snapshot.identity.parentPid ?? null) === (prior.identity.parentPid ?? null)) score += 5;
    if (normalizeIdentityPart(snapshot.identity.commandLine ?? undefined) === normalizeIdentityPart(prior.identity.commandLine ?? undefined)) score += 4;
    if (normalizeIdentityPart(snapshot.identity.executionPath ?? undefined) === normalizeIdentityPart(prior.identity.executionPath ?? undefined)) score += 4;
    if ((snapshot.trust?.file?.sha256 ?? null) === (prior.trust?.file?.sha256 ?? null)) score += 3;
    if ((snapshot.trust?.signature ?? null) === (prior.trust?.signature ?? null)) score += 2;

    const memoryDelta = Math.abs(snapshot.telemetry.memoryMb - prior.telemetry.memoryMb);
    if (memoryDelta < 10) score += 2;
    else if (memoryDelta < 100) score += 1;

    return score;
}

