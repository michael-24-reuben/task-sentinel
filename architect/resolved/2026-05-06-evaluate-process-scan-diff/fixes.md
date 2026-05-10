## Files changed

- [packages/policy-engine/src/evaluators/evaluateProcessScanDiff.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/evaluateProcessScanDiff.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/evaluateProcessScanDiff.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/evaluateProcessScanDiff.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/processScanDiff.types.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/processScanDiff.types.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/processScanDiff.defaults.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/processScanDiff.defaults.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/processScanDiffState.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/processScanDiffState.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/processIdentityKey.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/processIdentityKey.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/snapshotIndex.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/snapshotIndex.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/priorMatching.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/priorMatching.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/eventDetection.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/eventDetection.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/eventScoring.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/eventScoring.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/lifecycleDetectors.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/lifecycleDetectors.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/noiseSuppression.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/noiseSuppression.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/policyEvaluationFactory.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/policyEvaluationFactory.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/telemetryHistory.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/telemetryHistory.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/telemetryUtils.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/telemetryUtils.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/observerDecision.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/observerDecision.ts)
- [packages/policy-engine/src/evaluators/processScanDiff/normalization.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/policy-engine/src/evaluators/processScanDiff/normalization.ts)

## Implementation record

- Reduced the old top-level evaluator file to a compatibility entry point that re-exports the public scan-diff API from `processScanDiff/`.
- Moved the active orchestration loop into `processScanDiff/evaluateProcessScanDiff.ts`.
- Split state handling, identity normalization, snapshot indexing, prior matching, event detection, scoring, lifecycle detection, noise suppression, evaluation shaping, observer decision helpers, and telemetry helpers into dedicated subfiles.
- Preserved the existing evaluator contract so callers can continue importing from the old `evaluateProcessScanDiff.ts` path.

## Behavioral change

- Before: the full process scan-diff implementation lived in one broad evaluator file.
- After: the same evaluator flow is decomposed into focused modules with a thin compatibility entry point at the old path.

## Migration or refactor notes

- This change is a structural refactor intended to preserve existing behavior.
- The modular layout better matches the project's package boundaries and leaves room for future scan-level-specific tuning without re-expanding one file.
