# Implementation Plan

## Phase 1: Types and Contracts

Create:

```txt
packages/action-engine/src/types/actionPlan.ts
packages/action-engine/src/types/actionContext.ts
packages/action-engine/src/types/actionReceipt.ts
packages/action-engine/src/types/userInteraction.ts
```

Define:

```ts
ActionPlan
ActionPlanKind
ActionReceipt
ActionReceiptStatus
UserActionChoice
ActionContext
GuardResult
NotificationMessage
DecisionNotificationMessage
```

## Phase 2: Action Planner

Create:

```txt
packages/action-engine/src/ActionPlanner.ts
```

Responsibilities:

- convert `PolicyEvaluationResult` into `ActionPlan`
- map `PolicyEvaluationAction` to `ActionPlanKind`
- decide whether a user decision is required
- build notification-friendly messages
- create dedupe keys
- choose safe timeout defaults

Planning rules:

```txt
NOOP / IGNORE / ALLOW_TRUSTED -> NOOP
SNOOZE                       -> SNOOZE
NOTIFY                       -> NOTIFY
REQUIRE_CONFIRMATION         -> REQUEST_CONFIRMATION
AUTO_KILL_RECOMMENDED        -> REQUEST_CONFIRMATION or COUNTDOWN_CONFIRMATION
AUTO_KILL                    -> TERMINATE_PROCESS candidate, guarded
QUARANTINE                   -> QUARANTINE candidate, guarded
```

## Phase 3: Guard Pipeline

Create:

```txt
packages/action-engine/src/guards/safetyBoundaryGuard.ts
packages/action-engine/src/guards/duplicateActionGuard.ts
packages/action-engine/src/guards/staleProcessGuard.ts
packages/action-engine/src/guards/afkGuard.ts
packages/action-engine/src/guards/countdownGuard.ts
packages/action-engine/src/guards/privilegeGuard.ts
```

Initial MVP guards:

```txt
safetyBoundaryGuard
duplicateActionGuard
```

Post-MVP guards:

```txt
staleProcessGuard
afkGuard
countdownGuard
privilegeGuard
```

## Phase 4: Notification Providers

Create:

```txt
packages/action-engine/src/notifications/NotificationProvider.ts
packages/action-engine/src/notifications/ConsoleNotificationProvider.ts
packages/action-engine/src/notifications/NullNotificationProvider.ts
packages/action-engine/src/notifications/WindowsToastNotificationProvider.ts
```

MVP:

- `ConsoleNotificationProvider`
- `NullNotificationProvider`
- Windows provider interface/stub

Post-MVP:

- actionable Windows toast callback bridge

## Phase 5: Action Executor

Create:

```txt
packages/action-engine/src/ActionExecutor.ts
packages/action-engine/src/actions/notifyAction.ts
packages/action-engine/src/actions/requestConfirmationAction.ts
packages/action-engine/src/actions/observeAction.ts
packages/action-engine/src/actions/snoozeAction.ts
```

MVP:

- notify
- request confirmation
- deferred
- no-op
- receipt writing

Post-MVP:

- terminate
- quarantine
- process tree cleanup

## Phase 6: Action Receipt Store

Create:

```txt
packages/action-engine/src/history/ActionReceiptStore.ts
packages/action-engine/src/history/JsonlActionReceiptStore.ts
```

Use append-only JSONL.

Suggested path:

```txt
logs/actions/YYYY-MM-DD/action-0001.jsonl
```

## Phase 7: Observer Integration

Hook into observer after policy evaluation:

```ts
const policyEvaluations = policyEngine.evaluateMany(...);

await actionEngine.handleMany(policyEvaluations, {
  scanCount,
  startedAt,
  previousScan,
  currentScan,
  options,
});
```

The action engine should not slow down scanning. User decisions should be pending async state, not blocking the observer loop forever.

## Phase 8: Enable Real Termination Later

Only after the above works:

```txt
ProcessTerminator
WindowsProcessTerminator
DryRunProcessTerminator
```

Default to dry-run.
