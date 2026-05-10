# Implementation Contract

## Public API

```ts
export class ActionEngine {
  constructor(options: ActionEngineOptions);

  handleMany(
    evaluations: PolicyEvaluationResult[],
    context: ActionContext,
  ): Promise<ActionReceipt[]>;
}
```

## Options

```ts
export interface ActionEngineOptions {
  planner?: ActionPlanner;
  notificationProvider: NotificationProvider;
  receiptStore: ActionReceiptStore;
  processTerminator?: ProcessTerminator;
  dryRun?: boolean;
  suppressDuplicates?: boolean;
}
```

## Action Context

```ts
export interface ActionContext {
  scanCount: number;
  startedAtEpochMs: number;
  currentScan: ActiveProcessSnapshot[];
  previousScan: ActiveProcessSnapshot[];
  nowEpochMs?: number;
  dryRun?: boolean;
}
```

## Action Plan

```ts
export type ActionPlanKind =
  | 'NOOP'
  | 'NOTIFY'
  | 'REQUEST_CONFIRMATION'
  | 'COUNTDOWN_CONFIRMATION'
  | 'TERMINATE_PROCESS'
  | 'SNOOZE'
  | 'QUARANTINE'
  | 'DEFERRED';

export interface ActionPlan {
  planId: string;
  createdAtEpochMs: number;

  kind: ActionPlanKind;
  sourceAction: PolicyEvaluationAction;
  severity: ScanDiffSeverity;

  process: {
    pid: number;
    executableName: string;
    parentPid?: number | null;
    executionPath?: string | null;
    commandLine?: string | null;
  };

  reasons: string[];
  events: ProcessEvent[];
  matchedRuleIds: string[];

  requiresUserDecision: boolean;
  safeToExecute: boolean;

  userChoices?: UserActionChoice[];
  timeoutMs?: number;
  defaultOnTimeout?: UserActionChoice;

  dedupeKey: string;
}
```

## User Choices

```ts
export type UserActionChoice =
  | 'ALLOW_ONCE'
  | 'SNOOZE_15_MIN'
  | 'MONITOR'
  | 'TERMINATE'
  | 'WHITELIST'
  | 'BLOCK_RULE'
  | 'OPEN_DETAILS'
  | 'DISMISS';
```

## Receipt

```ts
export interface ActionReceipt {
  receiptId: string;
  planId: string;
  createdAtEpochMs: number;

  status:
    | 'PLANNED'
    | 'NOTIFIED'
    | 'CONFIRMED'
    | 'EXECUTED'
    | 'SKIPPED'
    | 'BLOCKED'
    | 'FAILED'
    | 'EXPIRED';

  action: ActionPlanKind;

  process: {
    pid: number;
    executableName: string;
    executionPath?: string | null;
  };

  userDecision?: UserActionChoice;
  reasons: string[];
  guardResults: GuardResult[];
  error?: string;
}
```

## Notification Provider

```ts
export interface NotificationProvider {
  notify(message: NotificationMessage): Promise<NotificationReceipt>;

  requestDecision(
    message: DecisionNotificationMessage,
  ): Promise<UserDecisionResponse>;
}
```

## Process Terminator

```ts
export interface ProcessTerminator {
  terminate(pid: number, options?: TerminateProcessOptions): Promise<TerminateProcessResult>;
}
```

MVP implementation should use:

```txt
DryRunProcessTerminator
```

not real process killing.
