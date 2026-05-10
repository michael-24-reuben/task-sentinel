# Observe Command Resolution Test Matrix

## Goal

Verify that `npm run task-sentinel observe` resolves primary command arguments correctly before handing control to the regular observe options resolver.

The primary argument layer is responsible for resolving:

```txt
mode | profile | scan-level
````

The options layer should start from the current unresolved argument after primary resolution stops.

## Intended Behavior

The command parser should support:

```txt
npm run task-sentinel observe
npm run task-sentinel observe --light
npm run task-sentinel observe --profile=standard
npm run task-sentinel observe --scan-level=identity
npm run task-sentinel observe --light --profile=standard
npm run task-sentinel observe --light --scan-level=identity
npm run task-sentinel observe --scan-level=identity --profile=standard
```

## Parsing Rules

### Mode

A mode argument such as:

```txt
--light
--standard
--surveillance
--full
```

should set:

```txt
scanLevelMode
scanLevel
profile
```

from the selected mode.

After resolving mode, the parser may continue searching for `--profile` or `--scan-level`.

### Profile

A profile argument such as:

```txt
--profile=standard
```

should set the collection profile.

After resolving profile, the parser should search once for `--scan-level`.

### Scan Level

A scan-level argument such as:

```txt
--scan-level=identity,trust
```

should resolve script sections and derive the profile from those sections when needed.

After resolving scan-level, the parser should search once for `--profile`.

### Options Handoff

If the current argument is not mode, profile, or scan-level, the parser must not consume it.

Instead, it should hand control to `resolveObserveContext` with the current argument still available.

Example:

```txt
npm run task-sentinel observe --once
```

`--once` must remain unresolved when option parsing begins.

## Key Risk

The parser may accidentally consume the first runtime option if the primary resolver advances even when no primary argument matched.

That would break commands such as:

```txt
npm run task-sentinel observe --once
npm run task-sentinel observe --interval=1000
npm run task-sentinel observe --max-scans=2
```

