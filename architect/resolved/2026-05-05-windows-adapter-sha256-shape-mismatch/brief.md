## Problem

The adapter investigation started from a report that the standalone process-row test can surface security fields such as `SHA256`, while the collector adapter path appears to "miss" those same values.

## Expected behavior

- Running the observer through `WindowsProcessAdapter` should return `SHA256` values when the PowerShell script can resolve process executable paths.
- The PowerShell security collection path should be able to compute file hashes in the spawned `powershell.exe` session.
- Performance-counter collection should not fail because of PowerShell variable-name collisions.

## Actual behavior

- Raw adapter logging showed `ExecutablePath` values were present but `SHA256` was `0` across the returned rows.
- Enabling PowerShell logging exposed repeated failures inside the script security block:
  - `Get-FileHash` was not recognized in the spawned session.
  - `Get-AuthenticodeSignature` was found but its module could not be loaded.
- Separate warnings showed page-fault and sampled CPU collection were also failing because the script assigned to `$pid`, which collides with PowerShell's built-in read-only `$PID` variable.

## Evidence

- [packages/collector/src/get-process-rows.test.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/get-process-rows.test.ts)
  - the test reads raw `WindowsProcessRow` JSON directly from `Get-ProcessRows.ps1`
  - the updated test compares raw `SHA256` to adapter `trust.sha256` and snapshot `trust.file.sha256`
- [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts)
  - raw adapter logging confirmed `ExecutablePath` values were present while `SHA256` remained absent in parsed rows
- [packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1)
  - the security block previously depended directly on `Get-FileHash`
  - the page-fault and CPU-percent collectors used local `$pid` variables that conflict with PowerShell's built-in `$PID`

## Runtime evidence

- Elevated observer output showed repeated messages such as:
  - `hash failed ... The term 'Get-FileHash' is not recognized as the name of a cmdlet`
  - `signature failed ... 'Get-AuthenticodeSignature' command was found ... but the module could not be loaded`
  - `Page fault collection failed: Cannot overwrite variable PID because it is read-only or constant.`
  - `CPU percent collection failed: Cannot overwrite variable PID because it is read-only or constant.`

## Affected files

- [packages/collector/src/get-process-rows.test.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/get-process-rows.test.ts)
- [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts)
- [packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1)

## Reproduction status

Confirmed in source.

- The raw-shape normalization difference exists and was documented in the test.
- The actual missing-hash failure in the adapter path was reproduced as a PowerShell script runtime problem, not a TypeScript mapping problem.
