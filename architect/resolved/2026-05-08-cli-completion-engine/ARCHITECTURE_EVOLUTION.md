# Architecture Evolution & New Objectives

**Date**: May 9, 2026  
**Context**: User feedback revealed additional completion mechanism requirement

## Original Scope (Phase 1) ✅

Shell-based completion via generated scripts:
- PowerShell completer registration
- Bash/Zsh completion scripts
- User configures shell to enable Tab-completion
- Shell manages UI (dropdown menu)

**Status**: COMPLETED

---

## New Discovery (Phase 2) 🚀

User wants **IntelliSense-style inline completion** with real-time suggestions:

```
$ task-sentinel observe --scan[--scan-level]
                                ^^^^^^^^^^^^^^ grayed suggestion
```

Like PowerShell's auto-suggestion feature, but in the observer CLI itself.

---

## How They Differ

### Phase 1: Shell-Based (Current ✅)

```
User types command in shell
    ↓
User presses Tab
    ↓
Shell's event listener triggers
    ↓
Shell calls: CompletionEngine.suggest()
    ↓
Shell renders dropdown menu
    ↓ (Shell UI)
User sees suggestions
```

**No keystroke interception. No inline rendering. Shell handles all UI.**

### Phase 2: Interactive (Proposed 🚀)

```
User runs: task-sentinel observe
    ↓
App enters interactive mode
    ↓
Keystroke listener starts (raw stdin mode)
    ↓
User types: --scan-level=i
    ↓
    └─ On EACH keystroke:
       └─ CompletionEngine.suggest('task-sentinel observe --scan-level=i')
       └─ Render first suggestion in gray: "--scan-level=identity"
       └─ User sees: --scan-level=i[dentity] (gray part)
    ↓
User presses Tab
    ↓
Gray suggestion accepted
```

**Keystroke listening required. Inline rendering in ANSI. Real-time feedback.**

---

## Key Architectural Differences

| Aspect | Phase 1 (Shell) | Phase 2 (Interactive) |
|--------|-----------------|----------------------|
| **Event** | Shell Tab key | Raw keystroke listener |
| **Timing** | On demand (Tab press) | Real-time (each keystroke) |
| **Rendering** | Shell dropdown | ANSI inline gray text |
| **Control** | Shell owns UI | App owns UI |
| **Platform** | Shell-specific | Cross-platform (Windows, Linux, macOS) |
| **Trigger** | User manual | Automatic in interactive mode |

---

## Why Both Matter

**Phase 1 (Shell-based)**:
- ✅ Works with all shells (PowerShell, bash, zsh, fish)
- ✅ Invisible to user (shell handles it)
- ✅ Works remotely (SSH, cloud terminals)
- ✅ Works in scripts/batches
- ❌ Requires user to configure shell
- ❌ Requires Tab press

**Phase 2 (Interactive)**:
- ✅ Zero setup (just run observer)
- ✅ Real-time feedback
- ✅ More discoverable (grayed suggestions)
- ✅ Faster workflow (no Tab needed)
- ✅ No shell configuration required
- ❌ Only in interactive terminal (not scripts)
- ❌ Cross-platform complexity

**Both should coexist:**
- `observer` → Interactive mode (default)
- `observer --pipe` or when piped → Non-interactive
- `task-sentinel completion powershell` → Generate shell script (Phase 1)

---

## Technology Needed for Phase 2

### Core Libraries
- `blessed` - Terminal UI with raw key capture
- `ink` - React-based terminal rendering
- ANSI escape codes (for colors, cursor movement)

### Key Components
1. **KeyListener** - Raw stdin mode, capture each keystroke
2. **InlineSuggestionRenderer** - Draw grayed text, manage cursor
3. **CompletionEngine** (already built!) - Provide suggestions

### Cross-Platform Challenge
- Windows: PowerShell/WSL stdin handling
- Linux: Unix TTY raw mode
- macOS: Unix TTY raw mode
- Need to detect TTY vs pipe and adapt

---

## Integration with Existing System

```
@task-sentinel/cli-completion
    ├── Phase 1: renderPowerShellCompletion() ✅
    │   └── Generates shell scripts
    │   └── Handler: completionCommand()
    │
    └── Phase 2: IntelliSense layer (🚀)
        └── KeyListener + Renderer
        └── Calls same CompletionEngine
        └── Default interactive mode
```

**The `CompletionEngine` is the heart** - both phases use it for suggestions!

**Only difference**: How suggestions are displayed and triggered.

---

## Implementation Path

1. ✅ Phase 1 complete (shell-based)
2. 🚀 Phase 2 design (interactive mode)
   - Pick terminal library (blessed or ink)
   - Implement keystroke listener
   - Implement ANSI renderer
   - Wire into observer CLI
   - Test cross-platform
   - Make interactive mode default

---

## Why the Change?

**Users expect modern CLI behavior**:
- Real-time suggestions (like VS Code, modern shells)
- No installation/setup required
- Immediate feedback while typing

**Shell-based** is great for automation but **lacks interactivity**.

**Both mechanisms** give flexibility:
- Automation → shell-based
- Interactive use → inline
- Same engine powers both


