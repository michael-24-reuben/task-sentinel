# CLI Completion Engine

## Goal (Evolved)

Implement a **multi-faceted CLI completion system** for Task Sentinel that supports:

1. **Phase 1 (✅ COMPLETED)**: Shell-based completion via generated scripts (PowerShell, bash, zsh)
2. **Phase 2 (🚀 NEW)**: Interactive inline completion with real-time suggestions

## Phase 1: Shell Integration ✅

The completion definition file already exists at:

```txt
apps/observer-cli/src/completion/task-sentinel.completion.json
```

The implementation logic lives in:

```txt
packages/cli-completion
```

The completion package reads a command grammar JSON file and generates shell completion suggestions for the Task Sentinel CLI.

**Current Scope**: Start with the `observe` command.

The initial completion grammar follows this shape:

```txt
task-sentinel observe <mode/(field|profile)> [options]
```

Meaning:

- `mode` is one of the mode shortcut flags.
- `field` is scan-level selection.
- `profile` is profile override.
- `options` are unordered repeatable runtime options.

**Status**: ✅ COMPLETED with PowerShell rendering.

---

## Phase 2: Interactive Inline Completion 🚀

### New Objective

Add **IntelliSense-style inline suggestions** similar to PowerShell's auto-suggestions.

When user types in observer CLI interactively:

```
$ task-sentinel observe --scan[--scan-level]
                                ^^^^^^^^^^^^^^ grayed inline suggestion
```

**The difference from Phase 1:**

| Phase 1 (Shell) | Phase 2 (Interactive) |
|-----------------|-----------------------|
| Shell shows Tab completion menu | App shows inline gray suggestions |
| Event: User presses Tab | Event: Every keystroke |
| Shell renders UI | App renders UI with ANSI codes |
| Requires shell setup | Zero setup needed |

### Current Mechanism (Phase 1)

**No keystroke listener:**

```
User presses Tab in shell
    ↓
CompletionEngine.suggest() is called
    ↓
Shell renders dropdown
```

### Desired Mechanism (Phase 2)

**Keystroke listener required:**

```
User runs: task-sentinel observe
    ↓
App enters interactive mode with keystroke listener
    ↓
User types: --scan-level=i
    ↓
On EVERY keystroke:
  - CompletionEngine.suggest() is called
  - Suggestion rendered in gray inline
    ↓
Inline suggestion shows: [dentity] (grayed part)
    ↓
User presses Tab → accept suggestion
```

### Why This Requires Changes

Current Phase 1 works on-demand (Tab key). Phase 2 needs:

- 🚀 Real-time keystroke listening (raw stdin mode)
- 🚀 ANSI rendering (colors, cursor control)
- 🚀 Terminal control library (blessed, ink, etc.)

**But the `CompletionEngine` stays the same!** Both use it for suggestions.

---

## Important Constraint

Do not hardcode `observe` behavior directly into the completion engine.

The package should be generic enough to consume a completion grammar file and produce suggestions from it.

Command-specific data should stay in:

```txt
apps/observer-cli/src/completion/task-sentinel.completion.json
```

---

## Status

| Phase | Status |
|-------|--------|
| Phase 1: Shell-based completion | ✅ Complete |
| Phase 2: Interactive inline suggestions | 🚀 Planned |

See `ARCHITECTURE_EVOLUTION.md` for technical details on both mechanisms.
