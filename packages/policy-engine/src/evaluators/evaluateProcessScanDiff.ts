// Re-export public API from the modular processScanDiff directory for backwards compatibility
export {evaluateProcessScanDiff,} from './processScanDiff/evaluateProcessScanDiff.js';

export {createProcessScanDiffState,} from './processScanDiff/processScanDiffState.js';

export type {
    EvaluateProcessScanDiffOptions, ProcessScanDiffState, ResolvedProcessEventThresholds,
} from './processScanDiff/processScanDiff.types.js';
