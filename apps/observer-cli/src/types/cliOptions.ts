import {LIGHT_PROFILE, LIGHT_SCAN, ProcessCollectionProfile} from "@task-sentinel/collector";
import {ObserverRuntimeOptions} from "./observerRuntime.js";
import * as trace_events from "node:trace_events";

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
    maxScans: undefined, // Max amount of scans before stopping. Undefined means it will run indefinitely until manually stopped.

    profile: LIGHT_PROFILE,
    scanLevel: LIGHT_SCAN,
    scanLevelMode: 'LIGHT',

    clearScreen: true, // Clear screen on new batch
    enableLogging: true, // Enable logging of policy evaluations to console. Can be set to false when using with custom onPolicyEvaluated callback that handles its own logging.

    policyEvaluationDispatch: 'await', // Await policy evaluation before next scan. 'detached' will not await and may cause overlapping evaluations if they take longer than the scan interval.
    requireAdmin: false,
};

