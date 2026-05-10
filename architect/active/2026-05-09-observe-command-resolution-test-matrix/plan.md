# Plan
## Objective
Build a command-resolution test matrix for `apps/observer-cli` that proves primary `observe` arguments hand off correctly to runtime option parsing, and that runtime termination behavior is explicit.
## Scope
1. Verify top-level `observe` parsing for:
   - mode flags
   - `--profile=...`
   - `--scan-level=...`
2. Verify non-primary runtime options are not consumed by the primary resolver.
3. Verify duplicate / conflicting primary arguments follow one consistent rule.
4. Verify scan loop termination behavior for:
   - `--once`
   - bounded `--max-scans=<n>`
   - missing or invalid `--max-scans` values
5. Capture whether `--max-scans=*` is rejected, defaulted, or intentionally treated as unbounded.
## Proposed Verification Path
- Review the parser and runtime loop together so command-resolution expectations match actual execution behavior.
- Use a focused test matrix rather than broad end-to-end coverage first.
- Prefer coverage that demonstrates argument handoff boundaries:
  - primary resolver stops before runtime options
  - runtime resolver starts at the current unresolved token
- Add a regression case for the infinite-loop concern:
  - if `--once` is absent and `--max-scans` is missing or invalid, the runtime may continue indefinitely by design
  - if that is acceptable, document it clearly
  - if not, the parser must reject the input earlier
## Risks
- The parser may treat invalid `--max-scans` input as “unset,” which can make the observer run forever.
- Duplicate primary flags may rely on blacklist behavior that is currently implicit rather than documented.
- Case-insensitive matching and alias rules may diverge between mode, profile, and scan-level paths.
## Deliverables
- A verified test matrix in `todo.md`.
- Supporting context in `context.md` and `notes.md`.
- Any follow-up implementation tasks needed to make termination behavior explicit.
