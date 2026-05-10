## Files changed

- [apps/observer-cli/src/observer.ts](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/apps/observer-cli/src/observer.ts)
- [AGENTS.md](C:/Users/jbeas/Repositories/Dev.web-2026/artifacts/task-sentinel/AGENTS.md)

## Implementation record

- Replaced the warning-only downgrade in `runObserver()` with a thrown error when `options.requireAdmin` is set and `privilegeStatus.isAdmin` is `false`.
- Kept the privilege warning output intact so the user still sees why startup is being rejected.
- Updated repo guidance to document the strict `--require-admin` behavior in command examples and runtime notes.

## Behavioral change

- Before: non-admin startup with `--require-admin` warned and continued.
- After: non-admin startup with `--require-admin` aborts before the first scan and returns a fatal error message.

## Migration or refactor notes

- No package interface changes were required.
- The collector adapter and PowerShell script were not changed for this fix because the strict startup gate is now enforced earlier in the observer runtime.
