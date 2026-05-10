## Problem

The collector currently exposes two preset families in [packages/collector/src/adapters/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/constants.ts):

- `ProcessCollectionProfile` presets such as `STANDARD_PROFILE`, `SURVEILLANCE_PROFILE`, and `FULL_PROFILE`
- `ScriptSection[]` scan presets such as `LIGHT_SCAN`, `STANDARD_SCAN`, `SURVEILLANCE_SCAN`, and `FULL_AUDIT`

Those families do not consistently describe the same data surface, and the observer runtime treats them as separate inputs instead of one derived contract.

## Expected behavior

- A named scan preset should request a coherent set of row fields and the profile flags required to populate those fields.
- Selecting a scan level should not silently omit requested `ScriptSection` data because a separate `ProcessCollectionProfile` left the matching `include-*` flags disabled.
- Default CLI settings and shorthand modes should pair scan sections with a matching profile shape.

## Actual behavior

- `apps/observer-cli/src/cliOptions.ts` defaults to `profile: SURVEILLANCE_PROFILE` while also defaulting to `scanLevel: LIGHT_SCAN`.
- `apps/observer-cli/src/main.ts` pairs `--light` with `STANDARD_PROFILE` and `LIGHT_SCAN`, even though `STANDARD_PROFILE` includes fields such as execution path and command line that `LIGHT_SCAN` does not request.
- `parseScanLevel()` can derive profile aliases from arbitrary scan fields through `aliasesForScriptSections(scanFields)`, but it discards the result of `approveProcessCollectionFields(profileAliases)` instead of wiring the synthesized profile into runtime options.
- `packages/collector/src/adapters/windows/WindowsProcessAdapter.ts` emits every `include-*` and `needs-*` flag from the selected `ProcessCollectionProfile`, while `Get-ProcessRows.ps1` uses those `include-*` flags as the final gate for whether fields appear in JSON output.
- As a result, `approval: ScriptSection[]` can request fields that the PowerShell script never includes because the selected profile did not enable the corresponding `include-*` flags.

`FULL_PROFILE` is the least affected preset because it uses `include-all`, but the overall contract is still inconsistent because the scan-level and profile preset families are not aligned one-to-one.

## Evidence

- [packages/collector/src/adapters/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/constants.ts)
  - defines `STANDARD_PROFILE`, `SURVEILLANCE_PROFILE`, `FULL_PROFILE`
  - defines `LIGHT_SCAN`, `STANDARD_SCAN`, `SURVEILLANCE_SCAN`, `FULL_AUDIT`
  - defines `SCRIPT_SECTION_TO_PROFILE_ALIAS` and the helper path that can derive profile aliases from scan sections
- [apps/observer-cli/src/cliOptions.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/cliOptions.ts)
  - defaults to `SURVEILLANCE_PROFILE` plus `LIGHT_SCAN`
- [apps/observer-cli/src/main.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/main.ts)
  - parses `--profile=...` and `--scan-level=...` independently
  - computes profile aliases for custom scan fields but does not preserve the derived profile
- [packages/collector/src/enums/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/enums/constants.ts)
  - `profileFieldEntries(profile)` yields every profile flag and defaults unspecified values to `false`
- [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts)
  - `getScriptArgs(...)` serializes `include-*` and `needs-*` flags from the selected profile before invoking PowerShell
- [packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1)
  - documents that `include-*` flags gate which fields appear in output and `needs-*` flags gate expensive data sources

## Affected files

- [packages/collector/src/adapters/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/constants.ts)
- [packages/collector/src/enums/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/enums/constants.ts)
- [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts)
- [packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/scripts/Get-ProcessRows.ps1)
- [apps/observer-cli/src/cliOptions.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/cliOptions.ts)
- [apps/observer-cli/src/main.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/main.ts)

## Reproduction status

Confirmed in source.

- The preset mismatch is visible in the live constant definitions and default CLI wiring.
- The field-loss mechanism is visible in the adapter/script contract: `approval` requests sections, but `profile` still controls which output properties are emitted.
- No code was changed in this pass; this record only registers the issue.
