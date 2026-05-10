# Context

## Related CLI Grammar

The observe command has a primary argument phase before normal runtime options.

Intended shape:

```txt
task-sentinel observe <mode/(field|profile)> [options]
````

The primary section may include:

```txt
mode
profile
scan-level
```

The options section may include runtime flags such as:

```txt
--once
--interval=1000
--max-scans=2
--no-clear
--require-admin
```

## Primary Parser Concern

The parser must distinguish between:

```txt
primary observe arguments
```

and:

```txt
regular observe options
```

If the current argument is not recognized as a primary observe argument, it should not be consumed.

Instead, parsing should continue in `resolveObserveContext`.

## Important Edge Case

This command must work:

```txt
tsx apps/observer-cli/src/main.ts observe --once
```

If the primary parser consumes `--once`, then the options parser will never see it.

## Blacklist Behavior

Blacklist is used to prevent later arguments from overriding already resolved primary args.

Examples:

```txt
observe --light --standard
observe --profile=fast --profile=full
observe --scan-level=identity --scan-level=trust
```

The expected behavior should be one of:

```txt
first value wins
duplicate is rejected
duplicate is ignored
```

The chosen behavior should be consistent across mode, profile, and scan-level.

## Open Question

Should this be valid?

```txt
observe --scan-level=light
```

Current model suggests `light` is a mode, while scan-level usually expects values like:

```txt
identity
telemetry
resources
trust
deep
network
disk
gpu
window
security
all
cpu
memory
threads
handles
```

If `light` should be accepted as a scan-level alias, define it explicitly.

Otherwise, keep it as an invalid scan-level regression test.
