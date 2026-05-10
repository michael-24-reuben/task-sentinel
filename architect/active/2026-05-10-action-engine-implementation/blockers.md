# Blockers

## BLOCKED: Native notification callback mechanism

The action engine can define the `NotificationProvider` contract immediately, but actionable native Windows notification buttons require an implementation decision.

Open options:

1. Windows App SDK notification bridge.
2. PowerShell/BurntToast-style notification if callbacks are sufficient.
3. Small native companion process that owns toast activation and calls back into Task Sentinel over localhost/IPC.
4. Console-only confirmation fallback for MVP.

Required answer:

```txt
How will a toast button click resolve a pending ActionPlan.planId inside the running observer?
```

## BLOCKED: Real process termination policy

Before implementing actual termination, decide:

```txt
Can AUTO_KILL execute without user confirmation?
What timeout behavior is safe?
Does AFK always block destructive action?
Can SYSTEM_SUPPORT ever be terminated?
Should visible-window processes require confirmation?
```

Recommended default:

```txt
No real termination in MVP.
Dry-run only until notification + receipt + guard behavior is verified.
```

## BLOCKED: Ledger write ownership

User choices such as `WHITELIST`, `SNOOZE`, and `BLOCK_RULE` may imply persistent ledger writes.

Need decision:

```txt
Does action-engine write ledger rules directly?
Or does it emit an action receipt/event consumed by packages/ledger?
```

Recommended answer:

```txt
Action-engine writes receipts only.
Ledger package owns persistent user rules.
```
