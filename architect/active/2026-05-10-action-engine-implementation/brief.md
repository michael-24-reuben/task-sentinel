# Brief: Action Engine Implementation

## Request

Design and implement `packages/action-engine`.

The action engine consumes `PolicyEvaluationResult` output from `packages/policy-engine` and turns policy decisions into safe, auditable system actions.

The requested design must answer:

- what is needed
- what fields to inspect
- what to action on
- what requires user interaction
- how user interaction should happen
- what questions remain before implementation

## Important Constraint

User interaction should happen through native system notifications, specifically the Windows notification that appears near the bottom-right of the screen.

If actionable notification buttons are not possible or not reliable from the current Node/TypeScript runtime, this architect entry should request an implementation for that notification bridge instead of pretending it already exists.

## Scope

This entry covers the design and implementation plan for:

- action planning
- notification routing
- confirmation flow
- safety guards
- audit receipts
- dry-run action execution
- later process termination support

## Non-Goals

This entry does not implement:

- a full antivirus engine
- arbitrary LLM-driven process killing
- process tree cleanup in the MVP
- permanent ledger storage rules beyond action receipts
- privileged quarantine
- cross-platform notification support beyond abstractions

## Core Principle

`policy-engine` decides what should happen.

`action-engine` decides whether it is safe to execute now, how to ask the user, how to record the attempt, and how to avoid destructive behavior.
