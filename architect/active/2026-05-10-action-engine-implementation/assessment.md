# Assessment

## Current State

The observer already produces policy evaluations after scan diffing and policy rule evaluation.

The action engine should attach at this boundary.

## Main Risk

The action engine is the first package that may perform side effects against the operating system.

That makes it more dangerous than the collector, classifier, or policy engine.

## Diagnosis

The action engine must be deterministic and guard-heavy.

It should not use broad AI reasoning to decide whether to terminate a process.

It should only execute actions that were already selected by policy, and even then it should downgrade, defer, or block when safety context is missing.

## Safety Requirement

The action engine should treat missing evidence as a reason to reduce action strength.

Examples:

```txt
missing trust data       -> no auto-kill
LIGHT mode only          -> no destructive action
missing execution path   -> require confirmation
visible window           -> require confirmation
SYSTEM_SUPPORT vitality  -> require confirmation
CORE_OS vitality         -> block
```

## Implementation Bias

Prefer:

```txt
notify
confirm
defer
dry-run
receipt
```

over:

```txt
kill
quarantine
ledger mutation
tree cleanup
```

until the interaction and audit system is reliable.
