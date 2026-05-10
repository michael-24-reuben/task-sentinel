# Summary

This architect entry defines `packages/action-engine` as the safe execution layer after `packages/policy-engine`.

It consumes `PolicyEvaluationResult[]`, turns evaluations into `ActionPlan`s, applies safety guards, communicates with the user through notifications, and writes auditable `ActionReceipt` records.

The MVP should support notifications, confirmation requests, deferrals, duplicate suppression, JSONL receipts, and dry-run execution.

Real process termination should remain disabled by default until native notification callbacks, stale PID validation, AFK detection, countdown behavior, and safety boundaries are implemented and verified.

The most important unresolved design issue is the Windows actionable notification bridge: the project needs a reliable way for a toast button click to resolve a pending `ActionPlan.planId` in the running observer.
