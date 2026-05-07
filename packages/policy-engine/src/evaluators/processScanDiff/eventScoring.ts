import { ActiveProcessSnapshot } from "@task-sentinel/shared";
import { MatchedPrior } from "./processScanDiff.types.js";

export function scoreProcessChange(
    snapshot: ActiveProcessSnapshot,
    prior: ActiveProcessSnapshot,
    matchedBy: MatchedPrior['matchedBy'],
): number {
    let score = 0;

    if (matchedBy === 'IDENTITY' && snapshot.identity.pid !== prior.identity.pid) score += 1;
    if ((snapshot.identity.parentPid ?? null) !== (prior.identity.parentPid ?? null)) score += 1;
    if ((snapshot.identity.executionPath ?? null) !== (prior.identity.executionPath ?? null)) score += 1;
    if ((snapshot.identity.commandLine ?? null) !== (prior.identity.commandLine ?? null)) score += 1;
    if ((snapshot.trust?.file?.sha256 ?? null) !== (prior.trust?.file?.sha256 ?? null)) score += 1;
    if ((snapshot.trust?.signature?.publisher ?? null) !== (prior.trust?.signature?.publisher ?? null)) score += 1;
    if ((snapshot.trust?.signature?.valid ?? null) !== (prior.trust?.signature?.valid ?? null)) score += 1;

    return score;
}

export function scoreSuspiciousBinary(snapshot: ActiveProcessSnapshot): number {
    let score = 0;
    const flags = new Set(snapshot.classification.activeFlags.map(String));

    if (flags.has('SUSPICIOUS_PATH')) score += 35;
    if (flags.has('UNSIGNED')) score += 30;
    if (flags.has('PENDING_REVIEW')) score += 20;
    if (flags.has('POLICY_VIOLATION')) score += 40;
    if (flags.has('NETWORK_HEAVY')) score += 10;
    if (snapshot.trust?.signature?.valid === false) score += 25;
    if (!snapshot.trust?.signature?.publisher) score += 10;
    if (!snapshot.identity.executionPath) score += 5;

    return Math.min(score, 100);
}

