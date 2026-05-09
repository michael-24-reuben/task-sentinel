import {LIGHT_PROFILE, LIGHT_SCAN, ProcessCollectionProfile} from "@task-sentinel/collector";
import {ObserverRuntimeOptions} from "./observerRuntime.js";

export interface CliOptions extends ObserverRuntimeOptions {
    sampleWindowMs: number;
    profile: ProcessCollectionProfile;
}

export const DEFAULT_OPTIONS: CliOptions = {
    intervalMs: 5000, // Runs after every 5 second interval
    sampleWindowMs: 750, // Interval window to fetching a comparison data (recommended to keep a small time window for effective polling)
    cpuSpikePercent: 20,
    memorySurgeMb: 200,
    once: false, // Run once. Overrides maxScans value
    clearScreen: true, // Clear screen on new batch
    maxScans: undefined, // Max amount of scans before stopping. Undefined means it will run indefinitely until manually stopped.
    profile: LIGHT_PROFILE,
    scanLevel: LIGHT_SCAN,
    scanLevelMode: 'LIGHT',

    requireAdmin: false,

    policyEvaluationDispatch: 'await',
};

