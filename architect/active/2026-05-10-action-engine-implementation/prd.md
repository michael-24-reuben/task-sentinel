# PRD: `packages/action-engine`

## Goal

Build a deterministic execution layer that consumes `PolicyEvaluationResult` records and performs safe, auditable actions such as notify, request confirmation, snooze, defer, dry-run termination, and eventually terminate.

The action engine should not re-decide policy. It should execute or defer policy decisions safely.

## Inputs

Primary input:

```ts
PolicyEvaluationResult[]
```

Each evaluation may be one of:

```ts
LightPolicyEvaluation
StandardPolicyEvaluation
SurveillancePolicyEvaluation
FullPolicyEvaluation
```

Important fields:

```ts
evaluation.mode
evaluation.severity
evaluation.action
evaluation.safeToAutoAct
evaluation.events
evaluation.reasons
evaluation.matchedRuleIds
evaluation.process.identity.pid
evaluation.process.identity.executableName
evaluation.process.identity.parentPid
evaluation.process.identity.executionPath
evaluation.process.identity.commandLine
evaluation.process.classification.vitality
evaluation.process.classification.domain
evaluation.process.classification.activeFlags
evaluation.process.telemetry
evaluation.process.trust
evaluation.evidence
```

## Required Output

The action engine should produce an `ActionReceipt` for every planned, skipped, blocked, notified, confirmed, or executed action.

Receipts should be append-only JSONL records.

## User Interaction Requirement

For actions requiring user interaction, the primary communication channel is native Windows notification.

Required notification behavior:

- show process name
- show severity
- show recommended action
- show concise reasons
- expose decision buttons when possible
- associate user response with an `ActionPlan.planId`
- timeout safely
- never block the observer loop indefinitely

Preferred choices:

```ts
ALLOW_ONCE
SNOOZE_15_MIN
MONITOR
TERMINATE
WHITELIST
BLOCK_RULE
OPEN_DETAILS
DISMISS
```

## Action Types

```ts
type ActionPlanKind =
  | 'NOOP'
  | 'NOTIFY'
  | 'REQUEST_CONFIRMATION'
  | 'COUNTDOWN_CONFIRMATION'
  | 'TERMINATE_PROCESS'
  | 'SNOOZE'
  | 'QUARANTINE'
  | 'DEFERRED';
```

## Safety Model

Destructive actions must pass all guards:

- safety boundary guard
- stale process guard
- duplicate action guard
- AFK guard
- privilege guard
- countdown guard

Hard defaults:

```txt
CORE_OS        -> never auto-kill
SYSTEM_SUPPORT -> confirmation only
USER_LAND      -> auto-action candidate only if all guards pass
```

## MVP Behavior

The MVP should support:

- `NOOP`
- `NOTIFY`
- `REQUEST_CONFIRMATION`
- `DEFERRED`
- action receipts
- dry-run termination receipts
- console notification fallback
- Windows notification provider interface

The MVP should not actually terminate processes by default.

## Post-MVP Behavior

Later versions may support:

- real process termination
- process-tree cleanup
- quarantine
- privileged helper process
- native notification callback bridge
- ledger updates from user decisions
- AFK/lock/fullscreen detection
- notification digesting

## Acceptance Criteria

- Action engine can consume `PolicyEvaluationResult[]`.
- Every evaluation becomes either an action plan or an intentional skip.
- Destructive actions are blocked unless guards pass.
- Native notification abstraction exists.
- Console fallback exists.
- Pending user confirmation does not block observer scanning.
- Action receipts are written as JSONL.
- Dry-run mode is available.
- Actual process termination is disabled by default.
