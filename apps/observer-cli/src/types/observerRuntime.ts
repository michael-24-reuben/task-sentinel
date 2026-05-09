import {ProcessCollector, ScriptSection} from "@task-sentinel/collector";
import {UserDecisionRule} from "@task-sentinel/shared";
import {ProcessClassifier} from "@task-sentinel/classifier";
import {PolicyEvaluationMode} from "@task-sentinel/policy-engine";

export interface ObserverRuntimeOptions {
    intervalMs: number;
    once: boolean;
    clearScreen: boolean;
    maxScans?: number;
    scanLevel: ScriptSection[];
    scanLevelMode: PolicyEvaluationMode;
    cpuSpikePercent?: number;
    memorySurgeMb?: number;

    requireAdmin?: boolean;
    enableLogging?: boolean;

    policyEvaluationDispatch?: 'await' | 'detached'
}

export interface ObserverRuntimeConfig {
    collector: ProcessCollector;
    rules: UserDecisionRule[];
    options: ObserverRuntimeOptions;
    classifier?: ProcessClassifier;
}