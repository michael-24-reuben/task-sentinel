## Root cause

`evaluateProcessScanDiff.ts` had accumulated too many responsibilities in one module. The evaluator was handling orchestration, prior matching, event detection, restart and noise state, telemetry history shaping, normalization, observer decision helpers, and policy evaluation result creation in a single file.

## Why it happened

- The scan-diff engine grew around one entry point instead of splitting helper concerns into dedicated modules as the feature set expanded.
- The evaluator needed to support multiple scan styles and observer use cases, which pushed more state and helper logic into the same file.
- Shared helper boundaries had not been established yet for process identity, matching, scoring, lifecycle detection, telemetry utilities, and evaluation shaping.

## Affected behavior

- The file became harder to read and reason about.
- Small changes to one part of the scan-diff engine carried unnecessary risk because unrelated logic lived in the same module.
- Targeted testing and future extension were harder because responsibilities were not isolated.

## Risk level

Medium.

This was primarily a maintainability and refactorability issue rather than a confirmed runtime defect, but it affected a central evaluator in the policy-engine pipeline.

## Alternatives considered

- Leave the evaluator in one file and accept the growing maintenance cost.
- Split only a few helpers and keep most logic co-located.

The chosen fix moved the process scan-diff implementation into a dedicated `processScanDiff/` directory while keeping the old top-level evaluator path as a compatibility re-export.
