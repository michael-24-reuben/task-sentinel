## Root cause

The missing `SHA256` values were caused by the PowerShell script's security collection path, not by `WindowsProcessAdapter` being a class method or by the TypeScript mapping layers.

## Why it happened

- `Get-ProcessRows.ps1` attempted to compute file hashes with a direct `Get-FileHash` call inside the security block.
- In the spawned observer session, `Get-FileHash` was unavailable, so every hash attempt failed and `SHA256` stayed null for all rows.
- The same session also had trouble loading `Microsoft.PowerShell.Security`, which broke `Get-AuthenticodeSignature` for signature fields.
- Separate runtime warnings came from assigning to `$pid` in the page-fault and CPU-percent collectors. PowerShell treats `$pid` and `$PID` as the same variable name, and `$PID` is read-only.

## Affected behavior

- Adapter runs could return valid `ExecutablePath` values but no `SHA256` values.
- Signature fields could fail for the same reason in affected sessions.
- Page-fault and sampled CPU-percent telemetry emitted avoidable warnings and skipped those metrics.

## Risk level

Medium.

This was a correctness issue in the collector's security and telemetry enrichment path. It did not crash the full observer run, but it silently removed trust data that downstream policy logic could rely on.

## Alternatives considered

- Keep relying on `Get-FileHash` and require a specific PowerShell environment.
- Move hashing entirely out of PowerShell and into TypeScript.

The chosen fix kept the current architecture intact and made the script resilient by adding a .NET SHA256 fallback plus explicit module import attempts.
