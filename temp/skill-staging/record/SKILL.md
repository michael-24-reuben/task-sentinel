---
name: record
description: Manage repository engineering records in `architect/` for issues, milestones, todos, investigations, plans, and lifecycle updates. Use when Codex needs to create, update, move, reopen, resolve, archive, or summarize `architect/*` entries by following `architect/README.md` and keeping project work resumable across pending, active, blocked, resolved, and archived states.
---

# Record

## Overview

Use this skill to keep the repository's structured engineering memory accurate and usable. Treat `architect/README.md` as the contract for folder layout, lifecycle rules, file roles, and naming; use neighboring entries only as examples or drift checks.

## Workflow

1. Read `architect/README.md` before touching `architect/`.
2. Fail clearly if `architect/README.md` is missing, and say that the record contract is unavailable.
3. Inspect related `architect/pending`, `architect/active`, `architect/resolved`, and `architect/archived` folders to avoid duplicates and to understand current repo usage.
4. Infer the correct lifecycle state from the user request, then create or update the entry with the file set that matches that state.
5. Re-read the written files to verify the record stayed consistent with the contract and the user's request.

## State Selection

- Use `pending/` for known work that is not being implemented yet. This is the default when the user wants a record created without starting execution.
- Use `active/` for work currently being investigated, designed, or implemented.
- Use `blocked` status for active work that cannot proceed. Keep the folder in `active/` unless the user explicitly wants it deferred.
- Use `resolved/` only after the implementation or decision is complete and there is real verification evidence.
- Use `archived/` for obsolete, rejected, stale, or intentionally abandoned records.

For milestone-style work, do not invent a special top-level structure. Represent the milestone as an `architect/` entry, usually in `pending/` or `active/`, and use `brief.md`, `prd.md`, `plan.md`, `todo.md`, tags, and `meta.json` events to capture scope and progress.

## Entry Creation Rules

- Use the naming pattern from `architect/README.md`: `YYYY-MM-DD-short-kebab-title`.
- Prefer one focused entry per concern. Split unrelated bugs, refactors, PRDs, or research into separate folders.
- Keep `brief.md` stable after creation. Put evolving findings in `notes.md`, `context.md`, `plan.md`, `todo.md`, or the resolved files instead of rewriting the original statement.
- Keep `meta.json` valid JSON with no comments, no trailing commas, and no large prose blocks.
- Update lifecycle timestamps and append a matching event whenever the entry changes state.
- Preserve useful history when reopening or moving an entry; do not delete old resolution files unless they became misleading and the user explicitly wants them rewritten.

## Required File Sets

- New `pending/` entries should usually include `meta.json`, `brief.md`, `todo.md`, and `context.md`.
- `pending/` entries may also need `prd.md`, `plan.md`, or `blockers.md` depending on the request.
- `active/` entries should usually include `meta.json`, `brief.md`, `todo.md`, `context.md`, and `notes.md`, plus `plan.md` when the work has staged execution.
- `resolved/` entries should end with `meta.json`, `brief.md`, `assessment.md`, `fixes.md`, `verification.md`, and `summary.md`.
- `archived/` entries should usually keep `meta.json`, `brief.md`, and `summary.md`.

## Update Rules

- When the user asks only to register or track work, stay in record-management mode. Do not change code unless the user separately asks for implementation.
- When moving `pending` work into `active`, update `status`, `activatedAt`, `updatedAt`, and append a `MOVED_TO_ACTIVE` event.
- When blocking work, update `status` to `blocked`, refresh `updatedAt`, append a `BLOCKED` event, and write `blockers.md` if the blocker needs explanation.
- When resolving work, move the folder to `resolved/`, set `resolvedAt`, refresh `updatedAt`, append a `RESOLVED` event, and complete the resolution files.
- When reopening work, move it back to `active/`, clear `resolvedAt`, refresh `updatedAt`, append a `REOPENED` event, and continue in `notes.md`.

## Quality Bar

- Read `architect/README.md` first on every task instead of relying on memory.
- Check for an existing related entry before creating a new one.
- Prefer exact, concrete summaries over generic project-management language.
- Do not claim tests, verification, or root causes that were not actually established.
- If the README and live folders conflict, follow the README and mention the drift in the record or final response.
- Re-read the files you created or edited to make sure they remained parseable, focused, and contract-compliant.
