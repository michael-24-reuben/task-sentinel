import { ActiveProcessSnapshot, ProcessEvent } from "@task-sentinel/shared";
import { ProcessScanDiffState } from "./processScanDiff.types.js";
import {TelemetryHistoryEntry} from "../../policyEvaluation.js";

export function createTelemetryHistory(
    state: ProcessScanDiffState,
    prior: ActiveProcessSnapshot | undefined,
    limit: number,
    identityKey: string,
): TelemetryHistoryEntry[] {
    if (limit <= 0) return [];

    const existing = state.telemetryHistoryByIdentity.get(identityKey) ?? [];

    // Fallback for callers that do not pass a persistent state object.
    if (existing.length === 0 && prior) {
        return [snapshotToHistoryEntry(prior, [])].slice(-limit);
    }

    return existing.slice(-limit);
}

export function snapshotToHistoryEntry(snapshot: ActiveProcessSnapshot, events: ProcessEvent[]): TelemetryHistoryEntry {
    return {
        observedAtEpochMs: snapshot.observedAtEpochMs,
        telemetry: snapshot.telemetry,
        resources: snapshot.resources,
        activeFlags: snapshot.classification.activeFlags,
        events,
    };
}

