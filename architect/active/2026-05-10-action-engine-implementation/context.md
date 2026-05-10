# Context

## Existing Architecture

Task Sentinel currently flows through:

```txt
collector -> classifier -> policy-engine -> observer output
```

The action engine should attach after the policy engine.

## Existing Policy Shape

`PolicyEvaluationResult` is the action engine's main input.

Known result modes:

```txt
LIGHT
STANDARD
SURVEILLANCE
FULL
```

Mode implications:

```txt
LIGHT        -> cheap live signal; do not destructively act
STANDARD     -> normal observer decision; notify or confirm
SURVEILLANCE -> trust-aware review; can prepare guarded action
FULL         -> complete evidence; required for strongest actions
```

## Known Policy Actions

Current policy actions include:

```txt
ALLOW_TRUSTED
IGNORE
OBSERVE
NOTIFY
REQUIRE_CONFIRMATION
SNOOZE
AUTO_KILL
AUTO_KILL_RECOMMENDED
QUARANTINE
NOOP
```

## Existing Safety Boundary Direction

Known intended safety behavior:

```txt
CORE_OS        -> never auto-kill
SYSTEM_SUPPORT -> require confirmation
USER_LAND      -> eligible only if guards pass
```

## Important Existing Signals

The action engine should inspect:

```txt
severity
action
safeToAutoAct
events
reasons
matchedRuleIds
process.identity
process.telemetry
process.classification
process.trust
evidence
```

## Trust Philosophy

Trusted does not mean exempt.

Trusted means lower friction. The process should still be inspected for abnormal behavior, suspicious path changes, hash changes, invalid signatures, resource spikes, and policy violations.

## User Interaction Requirement

The user requested native system notifications.

On Windows this means toast/app notification style interaction.

The hard part is not showing a toast. The hard part is receiving reliable action-button callbacks into the running Node/TypeScript observer process.

This should be treated as a dedicated implementation concern.

## Logging/Audit Context

Raw action decisions should be stored as structured records, preferably JSONL.

This complements existing scan-log thinking:

```txt
human-live   -> compact sanitized output
bot-action   -> stable action/evaluation contract
audit        -> durable append-only JSONL records
debug        -> raw details
```
