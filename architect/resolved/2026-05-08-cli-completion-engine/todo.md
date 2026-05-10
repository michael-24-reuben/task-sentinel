# Todo

## Phase 1: Shell-Based Completion (✅ COMPLETED - May 9, 2026)

- [x] Create `packages/cli-completion`.
- [x] Add package `tsconfig.json`.
- [x] Add `src/types.ts`.
- [x] Add `src/loadCompletionSpec.ts`.
- [x] Add `src/validateCompletionSpec.ts`.
- [x] Add `src/suggestCompletions.ts`.
- [x] Add `src/normalizeTokens.ts`.
- [x] Add `src/render/renderPowerShellCompletion.ts`.
- [x] Export public API from `src/index.ts`.
- [x] Wire package into workspace build config.
- [x] Add simple smoke tests or examples for `observe`.
- [x] Confirm `apps/observer-cli/src/completion/task-sentinel.completion.json` is valid against the package types.
- [x] Add `completionCommand.ts` in observer CLI.
- [x] Integrate `parseAndRun()` into `apps/observer-cli/src/main.ts`.

**Result**: Shell-based completion engine working via PowerShell, bash, zsh integration (script generation).

---

## Phase 2: Interactive Inline Completion (🚀 FUTURE - NEW OBJECTIVE)

**New Objective**: Add real-time inline suggestions with key listeners (like PowerShell's IntelliSense grayed suggestions).

### 2.1 Architecture & Design
- [ ] Research terminal UI libraries: `blessed`, `ink`, `enquirer`
- [ ] Design keystroke listener that works cross-platform (Windows PowerShell, WSL, bash, zsh)
- [ ] Plan raw terminal mode handling (stdin/stdout control)
- [ ] Design inline suggestion rendering (ANSI escape sequences for colors, cursor positioning)
- [ ] Plan key bindings: Tab (accept), Escape (dismiss), Backspace (edit), Arrow keys (navigate)

### 2.2 Implementation
- [ ] Create interactive mode package or module in observer-cli
- [ ] Implement `KeyListener` class (captures raw keystrokes)
- [ ] Implement `InlineSuggestionRenderer` (displays grayed suggestions)
- [ ] Wire into `CompletionEngine` from `@task-sentinel/cli-completion`
- [ ] Handle special characters and multi-byte input

### 2.3 Integration
- [ ] Add `--interactive` flag or make it default mode
- [ ] Keep shell-based mode for scripting/piped input
- [ ] Detect TTY vs pipe and choose appropriate mode
- [ ] Update `main.ts` to route to interactive mode

### 2.4 Testing & Polish
- [ ] Cross-platform testing (Windows, WSL, Linux, macOS)
- [ ] Latency testing (ensure suggestions appear instantly)
- [ ] Handle terminal resizing, wrapping, special keys
- [ ] Documentation & usage examples
- [ ] Performance optimization

---

## Why the Change?

**Original Scope**: Shell integration (PowerShell/bash scripts generate completion)  
**New Discovery**: User wants IntelliSense-style inline suggestions (real-time, same terminal)

**Current Mechanism (Phase 1)**:
```
User types: task-sentinel observe --scan
Shell script generates completion → Shows in dropdown menu (shell-managed)
```

**Desired Mechanism (Phase 2)**:
```
User types: task-sentinel observe --scan
Key listener fires → Engine suggests "--scan-level" → Rendered in gray inline
User presses Tab → Suggestion accepted
```

**Both coexist**:
- **Shell-based** (Phase 1 ✅): For `Tab` completion when shell is configured
- **Interactive** (Phase 2 🚀): For real-time suggestions in terminal (new)

The `CompletionEngine` we built is perfect for Phase 2 - it already handles all the suggestion logic!
