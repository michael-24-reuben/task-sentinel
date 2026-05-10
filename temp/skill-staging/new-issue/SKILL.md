---
name: new-issue
description: Create or initialize a tracked issue discussion from a repository's `issues/about.md` registry contract. Use when Codex needs to open a new issue, scaffold a repo-native issue record, triage a bug into the repo's issue-tracking format, or fail cleanly because the registry definition file is missing.
---

# New Issue

Read the repository's issue-registry contract and use it as the source of truth for starting a new tracked issue. Do not invent folder layouts, filenames, or record sections when the repo already defines them.

## Required Contract Check

1. Check for `issues/about.md` before drafting or creating anything.
2. If `issues/about.md` does not exist, fail immediately.
3. State why the skill failed:
   - The repository is missing the file that defines how issues are tracked as registry records.
4. State what is needed:
   - A file at `issues/about.md`, or an explicitly designated equivalent, that defines the issue naming convention, directory layout, required record files, optional files, and what each file should contain.
5. Do not infer the structure from nearby folders when the contract file is missing. The explicit contract file is required.

## Read The Contract

After confirming `issues/about.md` exists:

1. Read `issues/about.md` before choosing filenames or drafting content.
2. Extract the following from the file:
   - naming convention for issue folders
   - pending vs resolved directory layout
   - required markdown files for each state
   - optional markdown files for each state
   - expected contents of each file
3. Use the contract's vocabulary and file layout exactly as written.
4. If the contract is ambiguous, call out the ambiguity and continue only where the contract is still clear.

## Start The Discussion

When the user asks to start a new issue discussion:

1. Summarize the reported problem in the contract's issue language.
2. Map the discussion into the record sections defined by `issues/about.md`.
3. Surface missing inputs explicitly instead of inventing them.
4. Keep unknowns as open questions or follow-up tasks.
5. If the contract distinguishes between unresolved and resolved records, default to the unresolved path unless the user explicitly asks to document a completed fix.

## Create The Record

If the user wants files created:

1. Use the folder naming convention defined by `issues/about.md`.
2. If the contract uses date-prefixed folders, use the current local date in that format.
3. Create the record in the contract-defined unresolved location by default.
4. Create only the files required by the contract, plus optional files only when their condition is met.
5. Keep `issue.md` human-authored in tone and centered on the user's reported problem.
6. Keep active work, investigation, verification, and pending decisions in the contract's checklist or support files.
7. If work is blocked, create the blocker file only when the contract allows it and the blocker is real.

## Output Rules

In the reply or drafted record:

1. Mention that `issues/about.md` was read and used as the source of truth.
2. Name the target folder that matches the contract.
3. State which required files were created or drafted.
4. If the skill failed, state the missing contract file and the exact requirement it must define.
5. Do not claim the repo uses a structure that was not confirmed from `issues/about.md`.

## Current Repo Contract

For the current `task-sentinel` repository, `issues/about.md` defines:

1. Folder names follow `YYYY-MM-DD-short-kebab-title`.
2. Unresolved records live under `issues/pending/`.
3. Pending records use `issue.md`, `todo.md`, and `context.md`, with optional `blockers.md`.
4. Resolved records live under `issues/resolved/`.
5. Resolved records use `issue.md`, `assessment.md`, `fixes.md`, `verification.md`, and `summary.md`.

Re-read the live file each time before acting in case the contract changes.
