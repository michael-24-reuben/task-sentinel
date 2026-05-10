# Todo

## Type Contracts

- [ ] Create `ActionPlanKind`.
- [ ] Create `ActionPlan`.
- [ ] Create `UserActionChoice`.
- [ ] Create `ActionReceipt`.
- [ ] Create `ActionContext`.
- [ ] Create `GuardResult`.

## Planner

- [ ] Implement `ActionPlanner`.
- [ ] Map `PolicyEvaluationAction` to `ActionPlanKind`.
- [ ] Build dedupe key helper.
- [ ] Build notification message helper.
- [ ] Add mode-aware action limits.

## Guards

- [ ] Implement `SafetyBoundaryGuard`.
- [ ] Implement `DuplicateActionGuard`.
- [ ] Add placeholder `StaleProcessGuard`.
- [ ] Add placeholder `AFKGuard`.
- [ ] Add placeholder `CountdownGuard`.
- [ ] Add placeholder `PrivilegeGuard`.

## Notifications

- [ ] Define `NotificationProvider`.
- [ ] Implement `ConsoleNotificationProvider`.
- [ ] Implement `NullNotificationProvider`.
- [ ] Add `WindowsToastNotificationProvider` stub.
- [ ] Research native actionable Windows notification callback support.
- [ ] Decide whether to use Windows App SDK bridge, PowerShell bridge, or local companion process.

## Execution

- [ ] Implement `ActionExecutor`.
- [ ] Implement notify action.
- [ ] Implement request-confirmation action.
- [ ] Implement deferred action.
- [ ] Implement dry-run terminate action.
- [ ] Keep real termination disabled by default.

## Receipts

- [ ] Define `ActionReceiptStore`.
- [ ] Implement append-only JSONL receipt store.
- [ ] Include guard results in receipts.
- [ ] Include notification result in receipts.
- [ ] Include user decision if available.

## Observer Integration

- [ ] Add optional `actionEngine` to observer runtime config.
- [ ] Call `actionEngine.handleMany(...)` after policy evaluation.
- [ ] Make action execution non-blocking or bounded.
- [ ] Add dry-run CLI flag if not already available.

## Tests

- [ ] Test `NOTIFY` mapping.
- [ ] Test `REQUIRE_CONFIRMATION` mapping.
- [ ] Test `AUTO_KILL` blocked for `CORE_OS`.
- [ ] Test `AUTO_KILL` blocked when `safeToAutoAct=false`.
- [ ] Test duplicate suppression.
- [ ] Test JSONL receipt output.
