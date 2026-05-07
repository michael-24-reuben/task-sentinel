import { ActiveProcessSnapshot, ProcessEvent } from "@task-sentinel/shared";
import { ProcessScanDiffState } from "./processScanDiff.types.js";
import { normalizeIdentityPart } from "./normalization.js";
import { DEFAULT_NOISE_PROCESS_NAMES } from "./processScanDiff.defaults.js";

export function shouldSuppressAsNoise(args: {
    snapshot: ActiveProcessSnapshot;
    events: ProcessEvent[];
    includeNoise: boolean;
    noiseProcessNames: Set<string>;
    state: ProcessScanDiffState;
    identityKey: string;
    restartLoopThreshold: number;
}): boolean {
    const {snapshot, events, includeNoise, noiseProcessNames, state, identityKey, restartLoopThreshold} = args;

    if (includeNoise) return false;
    if (events.length === 0) return false;
    if (!noiseProcessNames.has(normalizeIdentityPart(snapshot.identity.executableName))) return false;

    const highSignalEvents: ProcessEvent[] = [
        'CPU_SPIKE',
        'RAM_SPIKE',
        'NETWORK_SPIKE',
        'NEW_SUSPICIOUS_BINARY',
        'ORPHAN_DETECTED',
        'GHOST_PROCESS',
        'POLICY_MATCHED',
        'ACTION_RECOMMENDED',
        'ACTION_TAKEN',
    ];

    if (events.some((event) => highSignalEvents.includes(event))) return false;

    const restartCount = state.restartEpochsByIdentity.get(identityKey)?.length ?? 0;
    if (restartCount >= restartLoopThreshold) return false;

    return events.every((event) => event === 'PROCESS_STARTED' || event === 'PROCESS_EXITED' || event === 'PROCESS_CHANGED');
}

export function createNoiseSet(extraNames: string[] | undefined): Set<string> {
    const names = new Set(DEFAULT_NOISE_PROCESS_NAMES);

    for (const name of extraNames ?? []) {
        const normalized = normalizeIdentityPart(name);
        if (normalized) names.add(normalized);
    }

    return names;
}

