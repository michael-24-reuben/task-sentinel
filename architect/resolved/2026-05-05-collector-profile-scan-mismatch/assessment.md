## Root cause

The collector treated `scanLevel` and `profile` as independent knobs even though they jointly determine the PowerShell row shape. `scanLevel` chose which script sections were approved to run, while `profile` chose which `--include-*` and `--needs-*` flags were emitted. That separation allowed evaluation modes, scan presets, and emitted row fields to drift apart.

## Why it happened

- The observer CLI originally allowed named modes and explicit `--scan-level` parsing to select sections without forcing a matching `ProcessCollectionProfile`.
- The Windows adapter uses the profile as the final authority for emitted row fields, so a scan approval alone was not enough to guarantee that a requested field appeared in JSON output.
- The custom scan-field path already knew how to derive profile aliases from script sections, but the derived profile was not preserved as the runtime profile.

## Affected behavior

- A runtime could label an evaluation as `LIGHT`, `STANDARD`, `SURVEILLANCE`, or `FULL` while collecting a mismatched field surface.
- Missing or partial fields could propagate into snapshots and policy evaluations because the script emitted fewer properties than the selected mode implied.
- Default and shorthand CLI paths could produce inconsistent combinations of mode, scan sections, and profile flags.

## Risk level

High.

This was a contract bug in the collector/observer boundary. It directly affected the fidelity of collected evidence and the meaning of policy evaluation modes.

## Alternatives considered

- Keep `profile` and `scanLevel` fully independent and document valid combinations manually.
- Collapse everything into a single public preset and remove explicit profile overrides.

The chosen fix kept both concepts available but made the normal runtime path deterministic: named modes map to aligned presets, defaults use the matching fast pair, and custom scan-section input derives its profile from the selected sections.
