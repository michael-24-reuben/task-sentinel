## Root cause

The observer runtime treated `--require-admin` as advisory instead of strict. When the process was not elevated, `runObserver()` logged the validator warning and then mutated `options.requireAdmin` back to `false`, which allowed the scan loop to continue.

## Why it happened

- The privilege validator already modeled non-admin execution as degraded-but-possible.
- The observer CLI reused that warning path even when the user explicitly opted into a strict startup contract.
- The collector adapter and PowerShell script were not the active source of the mismatch in the current checkout; the main issue was the observer runtime downgrading the flag.

## Affected behavior

- `--require-admin` did not enforce what its name implied.
- Users could believe they were running in strict elevated-only mode while the observer was actually proceeding with reduced visibility.

## Risk level

Medium.

This is a behavioral correctness issue rather than a crash in the default path, but it weakens operator expectations and can produce incomplete scan results under a misleading CLI contract.

## Alternatives considered

- Thread `requireAdmin` all the way into the collector adapter and PowerShell script.
- Keep warning-only behavior and rename the flag.

The chosen fix was to fail fast in the observer before collection begins, which matches the requested contract with minimal surface-area risk.
