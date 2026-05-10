## Tests run

- `npm --prefix apps/observer-cli run typecheck`
- `npm --prefix packages/collector run typecheck`

## Results

- Observer CLI typecheck passed.
- Collector typecheck passed.
- Live source confirms the default runtime pair is now `LIGHT_PROFILE` plus `LIGHT_SCAN`.
- Live source confirms named mode selection resolves through `MODE_TO_SCAN_LEVEL` and that custom scan-section input derives a profile with `profileFromScanSections(...)`.

## Manual checks

- Confirmed [apps/observer-cli/src/cliOptions.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/cliOptions.ts) now defaults to `LIGHT_PROFILE` and `LIGHT_SCAN`.
- Confirmed [apps/observer-cli/src/main.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/main.ts) computes `scanLevel` from the selected named mode or parsed scan sections, then derives `profile` from those sections unless `--profile=` is explicitly provided.
- Confirmed [packages/collector/src/adapters/constants.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/constants.ts) documents the `ScriptSection[] -> alias -> ProcessCollectionProfile` bridge used by the fix.
- Confirmed [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts) still uses the resolved profile as the final source of emitted `include-*` and `needs-*` flags, which is why this alignment fixes the mismatch.

## Remaining risks

- Explicit `--profile=` overrides can still produce deliberately mismatched combinations if the caller chooses them; that is now an advanced manual override rather than the default path.
- This verification confirms source alignment and package type safety, but it does not include an end-to-end PowerShell row-shape capture for every preset.

## Known limitations

- The current evidence is based on live code inspection plus focused typechecks.
- A fuller regression pass would still benefit from preset-specific adapter tests that assert expected row fields for `LIGHT`, `STANDARD`, `SURVEILLANCE`, and `FULL`.
