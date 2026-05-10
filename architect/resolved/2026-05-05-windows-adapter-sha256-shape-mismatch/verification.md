## Tests run

- `npm --prefix packages/collector run typecheck`
- Manual elevated observer rerun by the user after the PowerShell fix

## Results

- Collector typecheck passed.
- The user confirmed the updated script works in the observer path after the PowerShell fix.
- The earlier runtime symptom of missing `SHA256` values in the adapter path is resolved.

## Key runtime evidence before the fix

```text
[security] hash failed ... The term 'Get-FileHash' is not recognized as the name of a cmdlet
[security] signature failed ... the module could not be loaded
Page fault collection failed: Cannot overwrite variable PID because it is read-only or constant.
CPU percent collection failed: Cannot overwrite variable PID because it is read-only or constant.
```

## Manual checks

- Confirmed the security block now hashes through `Get-Sha256Hex` instead of depending solely on `Get-FileHash`.
- Confirmed the page-fault and CPU-percent collectors no longer assign to `$pid`.
- Confirmed the test file documents the raw `SHA256` path versus the normalized adapter and snapshot trust paths.

## Remaining risks

- `Get-AuthenticodeSignature` still depends on the session being able to load the security module; the fix added explicit import attempts, but signature behavior can still vary by host environment.
- The current verification is based on user confirmation in the elevated observer environment, not a fully reproduced elevated run inside this Codex shell.

## Known limitations

- This resolved issue proves the reported adapter `SHA256` failure is fixed.
- It does not change the underlying normalized trust-field shape, which remains a separate debugging consideration.
