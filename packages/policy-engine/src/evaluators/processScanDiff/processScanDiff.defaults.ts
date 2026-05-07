import { EvaluateProcessScanDiffOptions, ResolvedProcessEventThresholds } from "./processScanDiff.types.js";
import {DEFAULT_PROCESS_EVENT_THRESHOLDS, ProcessEvent} from "@task-sentinel/shared";

export const DEFAULT_TELEMETRY_HISTORY_LIMIT = 5;
export const DEFAULT_NEW_SUSPICIOUS_BINARY_SCORE = 70;
export const DEFAULT_RESTART_WINDOW_MS = 5 * 60 * 1000;
export const DEFAULT_RESTART_LOOP_THRESHOLD = 3;

export const DEFAULT_NOISE_PROCESS_NAMES = new Set([
    'yourphoneappproxy.exe',
    'phoneexperiencehost.exe',
    'searchhost.exe',
    'startmenuexperiencehost.exe',
    'runtimebroker.exe',
    'widgetservice.exe',
    'widgets.exe',
]);

export const POLICY_EVENTS = new Set<ProcessEvent>([
    'POLICY_MATCHED',
    'ACTION_RECOMMENDED',
    'ACTION_TAKEN',
]);

export function resolveThresholds(thresholds: EvaluateProcessScanDiffOptions['thresholds'] = {}): ResolvedProcessEventThresholds {
    return {
        ...DEFAULT_PROCESS_EVENT_THRESHOLDS,
        NEW_SUSPICIOUS_BINARY: DEFAULT_NEW_SUSPICIOUS_BINARY_SCORE,
        ...thresholds,
    };
}

