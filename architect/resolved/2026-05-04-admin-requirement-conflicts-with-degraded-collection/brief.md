## Problem

The pending issue was originally written as if `WindowsProcessAdapter.invokeGetProcessRows()` always invoked `Get-ProcessRows.ps1` with `--require-admin=true`, causing a hard failure when the observer was not elevated.

That diagnosis is no longer reliable against the current checkout.

## Expected behavior

- Running the observer without elevation should either:
  - degrade gracefully and continue collecting reduced telemetry, or
  - fail immediately with a deliberate, user-visible `--require-admin` contract.
- The observer CLI, privilege validator, collector adapter, and PowerShell script should all implement the same admin requirement semantics.

## Actual behavior

- The active collector path in [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts) calls `getScriptArgsAll()` without options, which currently emits `--require-admin=false` by default.
- A separate legacy helper path, `getScriptArgs(...)`, still contains a hard-coded `--require-admin=true`, but that path is commented out and not used by `listProcesses()`.
- The observer runtime in [apps/observer-cli/src/observer.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/observer.ts) explicitly downgraded `options.requireAdmin` back to `false` after warning when the session was not elevated.
- The repo therefore had an admin-semantics mismatch: the CLI exposed a strict-sounding flag, but the runtime silently converted it into warning-only behavior.

## Evidence

- [packages/collector/src/adapters/windows/WindowsProcessAdapter.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/WindowsProcessAdapter.ts)
  - `listProcesses()` uses `this.getScriptArgsAll()`.
  - `getScriptArgsAll()` emits ``--require-admin=${options.requireAdmin === true ? 'true' : 'false'}``.
  - `getScriptArgs(...)` still contains a literal `--require-admin=true`, but that path is not active.
- [apps/observer-cli/src/observer.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/observer.ts)
  - non-admin mode logs warnings
  - the pre-fix runtime reset `options.requireAdmin` to `false` instead of aborting
- [packages/collector/src/adapters/windows/Get-ProcessRows.ps1](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/packages/collector/src/adapters/windows/Get-ProcessRows.ps1)
  - the script hard-fails if `--require-admin=true` is passed in a non-admin session

## Affected files

- [apps/observer-cli/src/observer.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/observer.ts)
- [AGENTS.md](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/AGENTS.md)

## Reproduction status

Confirmed before the fix as a contract mismatch in source, and verified after the fix with a non-admin shell using the compiled observer entrypoint.
