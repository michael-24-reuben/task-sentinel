## Files changed

- [packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1)
- [packages/collector/src/get-process-rows.test.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/get-process-rows.test.ts)

## Implementation record

- Added `Import-ModuleFromPsHomeIfPresent` so the script attempts to load PowerShell utility/security modules before trust collection.
- Added `Get-Sha256Hex`, which prefers `Get-FileHash` when available and falls back to .NET SHA256 when it is not.
- Replaced the direct `Get-FileHash` dependency in the security cache path with `Get-Sha256Hex`.
- Renamed local `$pid` variables in the page-fault and CPU-percent collectors to avoid collision with PowerShell's built-in `$PID`.
- Expanded the standalone test to compare the raw-row `SHA256` field with the normalized adapter and snapshot trust paths, which made the earlier shape mismatch explicit during debugging.

## Behavioral change

- Before: the script could produce `ExecutablePath` but no `SHA256` when `Get-FileHash` was unavailable in the spawned session.
- After: hashing can still succeed through the .NET fallback, so `SHA256` is no longer blocked on that cmdlet being present.
- Before: page-fault and sampled CPU collection warned about overwriting `PID`.
- After: those telemetry collectors use non-conflicting local variable names.

## Migration or refactor notes

- No package interface changes were required.
- The normalized trust-field shape in TypeScript was left intact; the actual fix was in the PowerShell data source.
