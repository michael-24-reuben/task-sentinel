# AGENTS.md - Task Sentinel Developer Guide

## Project Overview

**Task Sentinel** is a desktop-first **activity monitoring and policy engine** for Windows environments. It's a monorepo scaffold that collects system process data, classifies it against behavioral rules, applies security policies, and executes remediation actions.

### The Problem It Solves
Monitors workspace activity (processes, CPU, RAM, network) and enforces security policies through automated decision-making and response actions. Think of it as a runtime security policy engine with execution capabilities.

---

## Architecture & Components

### Core Module Structure
```
packages/
├── collector/      → Process & resource telemetry collection (Windows adapter)
├── classifier/     → Behavioral/vitality/domain tagging of processes
├── policy-engine/  → Scan-diff evaluation, trust scoring, safety boundaries
├── action-engine/  → Reserved scaffold for remediation responses
├── ledger/         → Reserved scaffold for SQLite/SQLCipher persistence
├── security/       → Reserved scaffold for hash/signature/path validation
└── shared/         → Enums, types, constants for all modules
```

Only `packages/collector`, `packages/classifier`, `packages/policy-engine`, `packages/cli-completion`, and `packages/shared` currently have active source inside `packages/`; `apps/observer-cli` is also a first-class runtime package. The other package folders are placeholders.

**CLI Completion Package** (`packages/cli-completion`): Provides a reusable shell completion engine for generating shell completion suggestions based on a completion specification JSON file. Supports multiple sequence types, nested groups, value completions, prefix filtering, and PowerShell script generation.

`apps/observer-cli` now has its own package, bin entry, and build/typecheck scripts; `src/main.ts` parses CLI args, seeds in-memory user rules, constructs `ProcessCollector`, and delegates to `runObserver()`.

### Data Flow
1. **Collector** (`packages/collector/src/processCollector.ts`, `packages/collector/src/adapters/adapterContext.ts`, Windows adapter) → selects the OS adapter, samples twice `sampleWindowMs` apart, enriches raw counters into telemetry, maps `WindowsProcessRow` via `mapWindowsProcessRow.ts`, and applies `projectSnapshot()`
   - **Collection Profiles** control which fields are collected: `LIGHT_PROFILE` (CPU, memory, threads, handles only) through `STANDARD_PROFILE`, `SURVEILLANCE_PROFILE`, to `FULL_PROFILE` (all fields including command line, network, GPU)
   - **Scan Levels** control which telemetry sections are evaluated: `LIGHT_SCAN` (cpu, memory, threads, handles), `STANDARD_SCAN` (above + disk, network, lifecycle, window), `SURVEILLANCE_SCAN` (above + user, owner, security), `FULL_AUDIT` (all sections including gpu, memory-deep, network-deep)
   - **Sampling** uses two process snapshots taken `sampleWindowMs` apart (default 750ms) to compute rates (CPU %, disk I/O, network throughput)
2. **Mapper / projector** (`packages/collector/src/mappers/mapRawProcess.ts`, `packages/collector/src/projectors/projectSnapshot.ts`) → normalizes enriched OS data into shared `ActiveProcessSnapshot` types and applies collector projections
3. **Classifier** → enriches snapshots with vitality and deterministic behavior/resource flags
4. **Policy Engine** → `evaluateProcessScanDiff()` produces stateful scan-diff evaluations with restart/noise suppression, then `PolicyEngine` applies user decision rules, safety boundaries, and decision-matrix outcomes (including blocking or downgrading `AUTO_KILL`)
5. **Logging / smoke tests** (`packages/policy-engine/src/logging/PolicyLogger.ts`, `scripts/dev-test.ts`) → manual harnesses around the scan-diff pipeline
6. **Observer CLI** (`apps/observer-cli/src/main.ts`, `apps/observer-cli/src/runtime/observer.ts`, `apps/observer-cli/src/types/cliOptions.ts`) → runs continuous scans, classifies each snapshot, evaluates scan diffs, applies policy decisions, and writes debugging output to `.out/` directory with structured logs
7. **Desktop UI** (`apps/desktop/src/App.tsx`) → still the default Vite scaffold and not yet wired into the pipeline

**Key Insight**: Modules use shared types from `packages/shared` to maintain contract consistency. Each package is independently testable but tightly integrated through the pipeline.

One current exception: `packages/policy-engine/src/logging/PolicyLogger.ts` imports `ScriptSection` from `@task-sentinel/collector`, so not every cross-package dependency is shared-only yet.

---

## Developer Workflows

### Getting Started
```bash
# Root level commands (defined in /package.json)
npm install          # Install all workspace dependencies
npm run dev          # Start desktop app dev server (Vite HMR enabled)
npm run build:packages # Build workspace package references only
npm run build:observer # Build the observer CLI app only
npm run build:desktop # Build the desktop app only
npm run build        # Build React desktop app with TypeScript
npm run lint         # ESLint check for `apps/desktop` only (static analysis only, no fix)
npm run preview      # Preview built desktop app
npm run typecheck    # Run workspace type checks
npm run dev:test     # Run the legacy collector → classifier → diff harness
npm run dev:observer-cli # Run live observer CLI loop (window-based continuous scanning)
npm --prefix apps/observer-cli run dev # Run the observer package entrypoint directly
npm --prefix apps/observer-cli run build # Build the observer package
npm --prefix apps/observer-cli run typecheck # Type-check the observer package
```

#### Observer CLI Options
The observer CLI (`npm run dev:observer-cli`) supports configurable collection profiles, scan levels, and mode shortcuts:
```bash
# Mode shortcuts (apply both profile and scan level in one flag)
npm run dev:observer-cli -- --LIGHT       # LIGHT_PROFILE + LIGHT_SCAN (minimal: PID, CPU, memory, threads, handles)
npm run dev:observer-cli -- --STANDARD    # STANDARD_PROFILE + STANDARD_SCAN (normal observer mode)
npm run dev:observer-cli -- --SURVEILLANCE # SURVEILLANCE_PROFILE + SURVEILLANCE_SCAN (security-oriented)
npm run dev:observer-cli -- --FULL        # FULL_PROFILE + FULL_AUDIT (complete inspection)

# Profile-based collection patterns (independent from scan level)
npm run dev:observer-cli -- --profile=LIGHT          # Minimal overhead profile
npm run dev:observer-cli -- --profile=STANDARD       # Default observer profile
npm run dev:observer-cli -- --profile=SURVEILLANCE   # Security-oriented fields
npm run dev:observer-cli -- --profile=FULL           # All fields (executionPath, commandLine, network, GPU, etc.)

# Scan levels control which telemetry sections are collected
npm run dev:observer-cli -- --scan-level=LIGHT       # Light: memory, CPU, threads, handles
npm run dev:observer-cli -- --scan-level=STANDARD    # Standard: above + disk, CIM, metadata
npm run dev:observer-cli -- --scan-level=SURVEILLANCE # Surveillance: above + user, owner, security
npm run dev:observer-cli -- --scan-level=FULL        # Full audit: all sections (network, GPU, owner, etc.)

# Scan cadence and limits
npm run dev:observer-cli -- --once                   # Run one scan then exit
npm run dev:observer-cli -- --interval=5000          # Scan interval in milliseconds (default: 5000)
npm run dev:observer-cli -- --sample-window=750      # Time window between comparison samples (default: 750)
npm run dev:observer-cli -- --max-scans=10           # Stop after N scans
npm run dev:observer-cli -- --no-clear               # Keep output on screen (don't clear between scans)

# Threshold tuning
npm run dev:observer-cli -- --cpu-spike=25           # CPU surge threshold % to flag
npm run dev:observer-cli -- --memory-surge=300       # Memory surge threshold MB to flag

# Privilege validation
npm run dev:observer-cli -- --require-admin          # Require administrator privileges (abort if not running as admin)

# Logging and dispatch
npm run dev:observer-cli -- --interval=200           # Combined with other options; console output enabled by default

# Example: Standard observer every 8 seconds with 10 max scans
npm run dev:observer-cli -- --STANDARD --interval=8000 --max-scans=10

# Example: Surveillance with custom fields
npm run dev:observer-cli -- --profile=SURVEILLANCE --scan-level=identity,resources,security
```

### Build Pipeline for Desktop
The desktop build (`npm run build`) runs `npm run build:packages` first and then `npm run build:desktop`.
1. `tsc -b tsconfig.packages.json` – TypeScript compilation for package project references
2. `apps/desktop` build – `tsc -b` followed by `vite build` in the desktop workspace

This ensures type checking before bundling. TypeScript project references in `tsconfig.json` enable incremental builds.

The observer CLI has its own package-level build/typecheck pipeline in `apps/observer-cli/package.json` (`dev`, `build`, `typecheck`, `start`, `demo`, `fast`).

### Debugging & Testing
- **Desktop**: Open `http://localhost:5173` when running `npm run dev` (Vite default)
- **Pipeline smoke test**: `npm run dev:test` runs `scripts/dev-test.ts`, a legacy/manual harness around the collector → classifier → diff pipeline
- **Live observer loop**: `npm run dev:observer-cli -- --LIGHT` runs the observer CLI via `apps/observer-cli/src/main.ts`. Entry point is `main()` which parses CLI args via `resolveRuntimeArgs()`, seeds in-memory user decision rules, creates a `ProcessCollector`, and delegates to `runObserver()` in `runtime/observer.ts`.
  - **Observer Runtime** (`runObserver()` in `apps/observer-cli/src/runtime/observer.ts`): Handles the continuous scanning loop, registration of snapshot classification callbacks, scan-diff tracking, `evaluateProcessScanDiff()` state, and `PolicyEngine.evaluateMany()` policy application. Processes are keyed by `pid::executionPath` for diff detection across scans. Window-based limits (--max-scans) terminate the loop; zero maxScans means infinite scanning until manual interruption. Integrates with `@task-sentinel/ledger` for log template rendering using `.logfmt` templates (human.light.logfmt, human.standard.logfmt, human.surveillance.logfmt, human.full.logfmt).
- **Package modules**: No formal test framework is configured yet; use the root observer runner and `scripts/dev-test.ts` as the current manual harnesses
- **Type safety**: Run `npm run lint` and `npm run typecheck` to catch ESLint and compiler issues before commit

---

## Key Patterns & Conventions

### TypeScript Structure
- **Strict mode enabled** (tsconfig standards)
- **Project references** in `tsconfig.json` for monorepo coordination
- **Flat ESLint config** (ESLint v10+ format, not legacy `.eslintrc`)
- All source files: `.ts` (packages) or `.tsx` (React components), and local ESM imports/exports use explicit `.js` extensions in TypeScript source

### Module Public Interfaces
Each package exports from its `src/index.ts`. All modules use shared types:
```typescript
// Example: collector exports main class, types, adapters, and mapping helpers
export * from './processCollector.js';  // ProcessCollector class
export * from './types.js';              // ProcessCollectorOptions, ProcessCollectionProfile, ScriptSection, RawProcessTelemetry
export * from './adapters/constants.js'; // LIGHT_PROFILE, STANDARD_PROFILE, SURVEILLANCE_PROFILE, FULL_PROFILE, LIGHT_SCAN, STANDARD_SCAN, SURVEILLANCE_SCAN, FULL_AUDIT
export * from './adapters/windows/WindowsProcessRow.js';
export * from './adapters/windows/WindowsProcessAdapter.js';
export * from './mappers/mapRawProcess.js';

// Consumed by other packages as: import { ProcessCollector, LIGHT_SCAN, SURVEILLANCE_PROFILE } from '@task-sentinel/collector'
```

**Naming Convention**: Class names are PascalCase and descriptive (e.g., `ProcessCollector`, `PolicyEngine`, `ProcessClassifier`). These are the primary entry points. Constants for profiles and scan levels are UPPER_CASE and exported from `adapters/constants.ts`.

### Types & Enums Location
- **Process types** → `packages/shared/src/types/process.ts`
- **Snapshot types** → `packages/shared/src/types/snapshot.ts`
- **Snapshot store helper** → `packages/shared/src/store/processSnapshotStore.ts`
- **Telemetry types** → `packages/shared/src/types/telemetry.ts` (CPU %, disk I/O rates, network throughput, GPU usage, processes, threads, handles)
- **Event records** → `packages/shared/src/types/eventRecords.ts`
- **Policy types** → `packages/shared/src/types/policy.ts`
- **Collector types** → `packages/collector/src/types.ts` (ProcessCollectorOptions, RawProcessCounters, RawProcessTelemetry, ScriptSection, ProcessCollectionProfile)
**Collection profiles** (exported constants) → `packages/collector/src/adapters/constants.ts` (LIGHT_PROFILE, STANDARD_PROFILE, SURVEILLANCE_PROFILE, FULL_PROFILE, LIGHT_SCAN, STANDARD_SCAN, SURVEILLANCE_SCAN, FULL_AUDIT)
- **Enums** (process states, severity levels) → `packages/shared/src/constants/enums.ts`
- **Protected processes list** → `packages/shared/src/constants/protected-processes.ts`

**Why shared**: Prevents circular dependencies and ensures all modules speak the same language (e.g., `ProcessState.RUNNING`, `Severity.CRITICAL`).

**Collection Profiles Explained**: 
- `LIGHT_PROFILE`: PID, CPU, memory, threads, handles only
- `STANDARD_PROFILE`: Above + parent PID, execution path, command line, disk, network, lifecycle, window, CIM
- `SURVEILLANCE_PROFILE`: Above + user, owner, metadata/publisher, security context
- `FULL_PROFILE`: All available fields including GPU, deep inspection levels, all metadata

**Scan Levels Explained** (control which telemetry sections are collected):
- `LIGHT_SCAN`: cpu, memory, threads, handles (minimal telemetry)
- `STANDARD_SCAN`: Above + parent-pid, execution-path, command-line, cim, disk, network, lifecycle, window
- `SURVEILLANCE_SCAN`: Above + user, owner, metadata-publisher, security
- `FULL_AUDIT`: All sections including gpu, priority, memory-deep, disk-deep, network-deep

### Windows Integration
- **Main OS dependency**: `Windows processes, CPU, RAM, network` collection
- **Adapter pattern**: `packages/collector/src/adapters/adapterContext.ts` selects the OS adapter; `packages/collector/src/adapters/windows/WindowsProcessAdapter.ts` shells to `powershell.exe` and `Get-ProcessRows.ps1`, then `mapWindowsProcessRow.ts` converts rows into `RawProcess` before `mapRawProcess.ts` and `projectSnapshot.ts` shape the final snapshot
- **Windows row type**: `packages/collector/src/adapters/windows/WindowsProcessRow.ts` defines the raw process counter structure from Windows WMI/CIM
- **Data mapping**: `packages/collector/src/mappers/mapRawProcess.ts` normalizes raw OS data to shared `Process` types
- **Implication**: Core domain logic remains OS-agnostic; Windows-isms are isolated in adapters

### ProcessCollectorOptions & Sampling
The `ProcessCollector` accepts a configuration object controlling collection behavior:
```typescript
new ProcessCollector({
    sampleWindowMs?: number,      // Time between two samples for delta calculation (CPU %, rates). Default: 750ms. Lower = faster/reactive, higher = smoother/less CPU overhead
    logicalCpuCount?: number,     // Number of logical CPU cores for CPU % normalization. Auto-detected if omitted
    profile?: ProcessCollectionProfile,  // LIGHT_PROFILE, STANDARD_PROFILE, SURVEILLANCE_PROFILE, or FULL_PROFILE
    projection?: SnapshotProjection,     // Optional field filtering (omit commandLine, trust signals, etc. for privacy/performance)
});
```

**Key insight**: All async iteration starts with `collector.collect(scanLevel)` which:
1. Takes first snapshot with `sampleWindowMs` gap between samples
2. Enriches with telemetry (CPU %, I/O rates calculated from counter deltas)
3. Applies trust signals (hash, signature, known paths)
4. Maps to shared `ActiveProcessSnapshot` types
5. Applies projections (field filtering)
6. Returns array of snapshots and emits `onSnapshotMapped()` callbacks for each

### React & Vite Standards
- **React 19.2.5** with modern hooks (no class components)
- **Vite 8.0.10** for dev/build (fast HMR enabled by default)
- **React Refresh** via ESLint plugin ensures HMR works with Fast Refresh
- **No bundled component libraries yet** – use utility-first CSS or add shadcn/ui if needed
- **Asset imports** work directly: `import logo from './assets/vite.svg'` (Vite handles)

### ESLint Configuration
- **Flat config format** (JavaScript config, no JSON)
- **Enabled plugins**: React hooks, React Refresh (Fast Refresh), TypeScript ESLint
- **Global ignores**: `dist/` (build output)
- **Rule scope**: All `.ts` and `.tsx` files
- **Linting command**: `npm run lint` (no auto-fix by default; must add `lint:fix` if needed)

---

## Observer Runtime & CLI Patterns

### Bootstrap Flow
The observer CLI follows a specific bootstrap pattern:
1. **Parse CLI args** → `resolveRuntimeArgs(process.argv.slice(2))` returns strongly-typed `CliOptions`
2. **Initialize collector** → `new ProcessCollector({ sampleWindowMs, logicalCpuCount, profile })`
3. **Initialize rules ledger** → Seed in-memory `UserDecisionRule[]` in `apps/observer-cli/src/main.ts`; SQL ledger to be added later
4. **Validate OS privileges** → `await initAccessPrivilegeValidator()` checks if running as administrator; non-admin mode warns and continues by default, but `--require-admin` aborts startup before collection begins
5. **Start runtime** → `await runObserver({ collector, rules, options })`

**Admin Privilege Validation**: The observer validates runtime privileges using `initAccessPrivilegeValidator()` from `@task-sentinel/collector`. If `--require-admin` is not set, the observer logs warnings but continues with reduced visibility. If `--require-admin` is set and the process is not elevated, startup fails before the first scan.

### Scan Diff & Deduplication
The observer loop maintains process identity via `makeProcessKey(process)`:
- Key = `${pid}::${executionPath || executableName}` normalized to lowercase
- Processes are mapped into `Map<key, ActiveProcessSnapshot>` for O(1) lookup
- Scan differences detected by comparing current snapshot keys to previous scan keys
- Window-based diffs stored in `scanDiffState` for policy evaluation

### Callback Registration Pattern
**Important**: Callbacks must be registered **once** outside the loop to avoid duplicate listeners:
```typescript
// Register callback ONCE (not inside while loop)
collector.onSnapshotMapped((snapshot) => {
    // This fires for each process in each scan
    const classified = classifier.classify(snapshot, { resourceThresholds });
    // Queue async classification
    scanContext.pendingEvaluations.push(task);
});

// Then loop scans
while (true) {
    scanContext = { classifiedSnapshots: [], pendingEvaluations: [] };
    await collector.collect(scanLevel);
    await Promise.all(scanContext.pendingEvaluations); // Wait for classifications
}
```

### Lifecycle Control
- `--once` flag runs exactly one scan and exits
- `--max-scans=N` stops after N iterations
- `--interval=ms` adds delay between scans (does not include scan duration)
- Manual interrupt (`Ctrl+C`) terminates the loop

---

## Integration Points & Dependencies

### Inter-Package Dependencies
Declare in individual package's `package.json`:
```json
{
  "dependencies": {
    "@task-sentinel/shared": "file:../shared"
  }
}
```
Use npm workspaces; local package dependencies in `packages/*` are declared with file paths. Most domain types flow through `@task-sentinel/shared`, but `packages/policy-engine/src/logging/PolicyLogger.ts` currently imports `ScriptSection` from `@task-sentinel/collector`.

**Observer CLI App** (`apps/observer-cli/package.json`):
- Uses workspace package dependencies for `@task-sentinel/collector`, `@task-sentinel/classifier`, `@task-sentinel/policy-engine`, and `@task-sentinel/shared`
- **Scripts**: `dev`, `build`, `typecheck`, `start`, `demo`, and `fast` live in the package manifest
- **Entrypoint**: `apps/observer-cli/src/main.ts` exports `main()` async function (CLI parsing & bootstrap)
- **Runtime**: `apps/observer-cli/src/runtime/observer.ts` exports `runObserver()` which orchestrates the scan loop
- **CLI Options**: `apps/observer-cli/src/types/cliOptions.ts` defines `CliOptions` interface and `DEFAULT_OPTIONS`
- Exposes bin entrypoint from `dist/main.js`
- Supports mode shortcuts (`--LIGHT|STANDARD|SURVEILLANCE|FULL`), separate profiles (`--profile=LIGHT|STANDARD|SURVEILLANCE|FULL`), separate scan levels (`--scan-level=LIGHT|STANDARD|SURVEILLANCE|FULL`), scan limits (`--once`, `--max-scans`), and tuning (`--interval`, `--cpu-spike`, `--memory-surge`, `--sample-window`)
- **User Decision Rules**: Seeded in-memory rules in `apps/observer-cli/src/main.ts`; SQL ledger backend to be added later

### External Dependencies (Currently Minimal)
- **Runtime**: `react@19.2.5`, `react-dom@19.2.5`
- **Dev**: TypeScript, Vite, ESLint, React plugins, `tsx` (root and observer CLI dev runner)
- **To Add Later**: 
  - `better-sqlite3` or `@databases/sqlite` for ledger queries
  - Crypto for security module (e.g., `crypto-js` or Node's `crypto`)
  - Possibly a backend IPC layer (if not using Electron)

### Critical Files for Understanding Scope
- `docs/MVP_SCOPE.md` – intended MVP feature boundaries (currently empty; establish early)
- `docs/SECURITY_MODEL.md` – threat model & controls (currently empty; critical for policy engine)
- `README.md` – command reference and high-level structure
- `scripts/dev-test.ts` – legacy/manual smoke-test harness around the collector → classifier → diff pipeline
- `apps/observer-cli/src/main.ts` – CLI entrypoint, rule seeding, event callback hook integration
- `apps/observer-cli/src/args/resolveRuntimeArgs.ts` – Argument parsing with CliArgStream and mode resolution
- `apps/observer-cli/src/cli/CliArgStream.ts` – Low-level stateful argument stream with blacklist support
- `apps/observer-cli/src/commands/completionCommand.ts` – Shell completion command orchestration
- `apps/observer-cli/src/runtime/observer.ts` – Core observer loop, scan-diff state, classification callbacks, policy evaluation, log template rendering
- `apps/observer-cli/src/types/cliOptions.ts` – CLI option interface and defaults
- `apps/observer-cli/src/types/observerRuntime.ts` – Observer runtime config and options interface
- `apps/observer-cli/src/logging/templates/` – Mode-specific `.logfmt` templates for policy evaluation rendering (human.light.logfmt, human.standard.logfmt, human.surveillance.logfmt, human.full.logfmt)
- `packages/cli-completion/` – Reusable shell completion engine for generating completion suggestions, supporting nested groups, value completions, prefix filtering, and PowerShell script generation
- `apps/desktop/src/App.tsx` – default Vite desktop scaffold
- `packages/collector/src/adapters/windows/WindowsProcessAdapter.ts` – Windows WMI/CIM adapter
- `packages/collector/src/adapters/windows/WindowsProcessRow.ts` – raw Windows process counter structure

### Engineer Communication & Decision Tracking
The `architect/` directory stores engineering records, plans, investigations, and decision records using a structured format:
- **Naming convention**: `YYYY-MM-DD-short-kebab-title` (e.g., `2026-05-04-json-window-title-escape-crash`)
- **Status folders**: `pending/` (planned), `active/` (in progress), `blocked/` (paused), `resolved/` (completed), `archived/` (obsolete)
- **File roles**: `meta.json` (machine-readable metadata), `brief.md` (core statement), `plan.md` (structure), `todo.md` (checklist), `context.md` (background), `notes.md` (investigation scratchpad), `assessment.md` (diagnosis), `fixes.md` (resolution), `verification.md` (proof), `summary.md` (handoff)
- **Reference**: `architect/README.md` documents full conventions, templates, lifecycle rules, and tagging guidelines
- **Purpose**: Provides agents and humans with resumable context for work, decisions, and investigations without needing chat history

Key tags for agent searches: `collector`, `classifier`, `policy-engine`, `cli`, `logging`, `ui`, `shared-types`, `bug`, `prd`, `design`, `windows`, `powershell`

---

## Testing & Quality Standards

### Current Status
- **No test framework configured yet** – establish Jest/Vitest early in development
- **Linting**: ESLint enforced before commits (set up Husky or similar pre-commit hook)
- **Type safety**: TypeScript strict mode; leverage compiler errors over runtime surprises

### Recommendations
- **Unit tests**: Jest or Vitest for packages/collector, packages/classifier rules
- **Integration tests**: Policy engine + action engine workflows
- **E2E**: Desktop UI interactions (Playwright/Cypress when UI solidifies)

---

## When Adding New Features

1. **Define types first** → `packages/shared/src/types/`
2. **Add enums if needed** → `packages/shared/src/constants/enums.ts`
3. **Implement domain logic** in the appropriate package (e.g., new classifier rule → `packages/classifier/src/rules/`)
4. **Export from package index** → `packages/[name]/src/index.ts`
5. **Update shared telemetry schema** if adding new metrics → `packages/shared/src/types/telemetry.ts`
6. **Import shared types** in consuming packages; never re-declare types
7. **Run linting and type-check before PR** → `npm run lint && npm run typecheck && npm run build`

---

## Project Philosophy

- **Modular boundaries**: Each package owns one responsibility (single responsibility principle)
- **Shared foundations**: Types and enums live in shared; domain logic stays isolated
- **Windows-first but abstracted**: Adapter pattern keeps OS specifics from polluting core logic
- **Early-stage scaffold**: Most files are empty stubs; establish conventions as you implement
- **Type-safe**: Full TypeScript; avoid `any` types and enforce strict mode

---

## Quick Reference

| What                          | Where                        | Command                                                                  |
|-------------------------------|------------------------------|--------------------------------------------------------------------------|
| Start dev server              | `apps/desktop`               | `npm run dev`                                                            |
| Build library packages        | `packages/`                  | `npm run build:packages`                                                 |
| Build observer CLI app        | `apps/observer-cli`          | `npm run build:observer`                                                 |
| Build desktop app             | `apps/desktop`               | `npm run build:desktop`                                                  |
| Build for production          | `apps/desktop`               | `npm run build`                                                          |
| Type check workspaces         | `npm` (root)                 | `npm run typecheck`                                                      |
| Type check + bundle           | `npm` (root)                 | `npm run build`                                                          |
| Lint code                     | `npm` (root)                 | `npm run lint`                                                           |
| Run live observer CLI         | `apps/observer-cli`          | `npm run dev:observer-cli -- --LIGHT`                                    |
| Run with STANDARD mode        | `apps/observer-cli`          | `npm run dev:observer-cli -- --STANDARD`                                 |
| Run with custom scan level    | `apps/observer-cli`          | `npm run dev:observer-cli -- --profile=FULL --scan-level=identity,trust` |
| Add new package               | `apps/` / `packages/`        | Create folder under a workspace glob; it is picked up automatically      |
| Define shared type            | `packages/shared/src/types/` | Add `.ts` file and export from `index.ts`                                |
| Access shared types elsewhere | any package                  | `import { SomeType } from '@task-sentinel/shared'`                       |

---

## Gotchas & Lessons

- **Project references matter**: TypeScript `tsc -b` builds in dependency order; misconfigured references cause build failures
- **Flat ESLint config is new**: Don't mix with legacy `.eslintrc` files; use flat config everywhere
- **Vite HMR requires React Refresh plugin**: Ensure `@vitejs/plugin-react` is active and ESLint plugin configured
- **Observer callback registration**: Register `onSnapshotMapped()` callbacks **outside** the scan loop to avoid duplicate listener accumulation. Callbacks fire once per process per scan.
- **Profiles vs Scan Levels are orthogonal**: `profile` (LIGHT/STANDARD/SURVEILLANCE/FULL) controls *which* fields are collected by the adapter; `scanLevel` (LIGHT/STANDARD/SURVEILLANCE/FULL) controls *which* telemetry sections are processed. Both are independent. Mode shortcuts like `--LIGHT` set both to matching levels. Custom combinations are allowed: `--profile=SURVEILLANCE --scan-level=LIGHT`.
- **Sampling window affects reactivity**: Default `sampleWindowMs: 750` means 750ms between first and second snapshot for rate calculation. Lower values are faster but noisier; higher values are smoother but lag behind real-time changes.
- **Log template rendering**: Observer output is rendered via `.logfmt` templates loaded from disk. Each mode has a dedicated template (human.light.logfmt, etc.). Templates use flattened field selectors and support conditionals, formatting, and escaping. Raw policy evaluation records are stored separately as JSONL for audit/debug.
- **Windows adapter is not portable**: Process collection uses Windows WMI/CIM APIs; macOS/Linux will need separate adapters
- **Shared types are the contract source**: `packages/shared` owns schemas, enums, shared types, and small helpers such as `ProcessSnapshotStore`; keep collector/policy runtime logic in their owning packages
- **User decision rules are in-memory**: Current bootstrap seeds `UserDecisionRule[]` in `apps/observer-cli/src/main.ts`. SQL-backed ledger integration is planned but not yet implemented; no persistence between restarts.
- **Mode shortcuts vs separate options**: Mode flags like `--LIGHT`, `--STANDARD`, `--SURVEILLANCE`, `--FULL` set both profile and scan level at once. For fine-grained control, use `--profile=<name>` and `--scan-level=<level>` separately. First-provided option wins; conflicting later options are blacklisted.
- **CLI argument parsing**: The `CliArgStream` class handles stateful argument consumption with a blacklist mechanism to prevent conflicting options (e.g., `--once` blacklists `--max-scans`). Reserved for future commands: `logs`, `completion` (shell infrastructure underway).

