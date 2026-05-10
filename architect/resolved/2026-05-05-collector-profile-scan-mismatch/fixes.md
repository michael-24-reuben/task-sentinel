## Files changed

- [apps/observer-cli/src/main.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/main.ts)
- [apps/observer-cli/src/cliOptions.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/cliOptions.ts)
- [packages/collector/src/adapters/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/constants.ts)

## Implementation record

- Added deterministic mode-to-scan-level mapping in `main.ts` so named policy modes resolve to matching scan presets.
- Added `profileFromScanSections(...)` in `main.ts` so custom `--scan-level=*` input now derives a `ProcessCollectionProfile` from the selected `ScriptSection[]`.
- Changed runtime option parsing so the observer uses the derived profile unless the user explicitly passes `--profile=...`.
- Updated CLI defaults in `cliOptions.ts` to the internally consistent pair `LIGHT_PROFILE` plus `LIGHT_SCAN`.
- Clarified the collector-side bridge in `constants.ts` by documenting how `SCAN_FIELD_TO_SCRIPT_SECTIONS` expands user-facing fields into script sections and how `SCRIPT_SECTION_TO_PROFILE_ALIAS` turns those sections into exact profile aliases.

## Behavioral change

- Before: mode labels, approved script sections, and emitted `include-*` flags could describe different evidence surfaces.
- After: named modes resolve to aligned scan presets, default runtime options are consistent, and custom scan-field input derives a matching collection profile automatically unless the user intentionally overrides it.

## Migration or refactor notes

- This fix preserves explicit `--profile=` support for advanced use, but the default runtime path is now mode-aligned and deterministic.
- The collector contract is now clearer: `scanLevel` controls which sections are allowed, while `profile` controls emitted fields and dependencies, with the section-to-profile bridge explicitly documented.
