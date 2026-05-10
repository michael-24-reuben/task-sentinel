## Tests run

- `npm --prefix apps/observer-cli run typecheck`
- `npm --prefix apps/observer-cli run build`
- `node apps/observer-cli/dist/main.js --require-admin --once`

## Results

- Typecheck passed.
- Build passed.
- The current shell was verified as non-admin.
- Running the compiled observer with `--require-admin --once` aborted before collection and returned exit code `1`.

## Key output

```text
IsAdmin: false
Task Sentinel is not running with Administrator privileges...
[OBSERVER FATAL] Error: Observer requires Administrator privileges when started with --require-admin. Restart the terminal or IDE as Administrator and try again.
```

## Manual checks

- Confirmed the thrown error originates from `runObserver()` before entering the scan loop.
- Confirmed the prior `options.requireAdmin = false` downgrade no longer exists in source.

## Remaining risks

- `tsx`-based live verification in this sandbox still hits `spawn EPERM`, so runtime verification used the compiled `dist/main.js` entrypoint instead of `npm run dev`.
- The collector adapter still contains an inactive helper path with a hard-coded `--require-admin=true`; it is not part of the active observer flow verified here.

## Known limitations

- This verification proves strict failure in a non-elevated shell.
- It does not prove the elevated success path in this sandbox because the current shell is not running as Administrator.
