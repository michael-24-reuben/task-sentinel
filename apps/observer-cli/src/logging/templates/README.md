# Task Sentinel Log Format Templates

Task Sentinel `logfmt` templates define how `PolicyEvaluationResult` records are rendered into compact human-readable logs.

They are intended for **human live output**, not durable audit/debug storage. Raw `PolicyEvaluationResult` records should still be stored separately as structured JSONL for audit, bot review, and action-package consumers. Human logs should stay compact, sanitized, and easy to scan.

---

## Purpose

The `logfmt` system lets Task Sentinel format policy evaluations without hardcoding console output in the observer loop.

Instead of writing formatting logic directly in TypeScript, each mode can have a template file:

```txt
human.light.logfmt
human.standard.logfmt
human.surveillance.logfmt
human.full.logfmt
````

Each template declares:

* which evaluation mode it supports
* which fields to render
* how arrays should appear
* how missing values should behave
* simple rendering rules such as enum filters and formatting

---

## Template Header

Every `.logfmt` file must start with a directive header:

```txt
#task-sentinel/log-template mode=LIGHT format=human version=1
```

Supported directive fields:

| Field     | Required | Description                                         |
|-----------|---------:|-----------------------------------------------------|
| `mode`    |      Yes | Evaluation mode supported by the template.          |
| `format`  |      Yes | Output format. Currently only `human` is supported. |
| `version` |      Yes | Template language version. Currently `1`.           |

Supported modes:

```txt
LIGHT
STANDARD
SURVEILLANCE
FULL
```

Example:

```txt
#task-sentinel/log-template mode=STANDARD format=human version=1
```

A template should only render evaluations matching its declared mode.

---

## Basic Field Tags

A field tag uses angle brackets:

```txt
<fieldName>
```

Example:

```txt
Process: <executableName> (<pid>)
CPU: <cpuPercent suffix="%">
```

Tags do **not** use full object paths by default.

Use flattened selector names:

```txt
<totalBytesPerSecond>
```

Not:

```txt
<process.telemetry.disk.totalBytesPerSecond>
```

The selector registry owns how a flattened name maps to the underlying `PolicyEvaluationResult`.

---

## Why Selectors Are Flattened

`PolicyEvaluationResult` is mode-specific.

For example:

* `LIGHT` has basic identity, basic telemetry, and active flags.
* `STANDARD` adds resources, disk/network telemetry, lifecycle, window, and classification.
* `SURVEILLANCE` adds trust, network, and security evidence.
* `FULL` uses a complete `ActiveProcessSnapshot` plus extended evidence.

The template should not need to know those nested shapes directly. It asks for stable human-facing names such as:

```txt
<pid>
<executableName>
<cpuPercent>
<memoryMb>
<activeFlags>
<trustScore>
<signaturePublisher>
<childCount>
```

The renderer resolves those aliases safely.

---

## Raw Path Escape Hatch

Raw object paths may be supported with `@`:

```txt
<@process.identity.pid>
```

This should be treated as an explicit escape hatch.

Prefer flattened selectors for normal templates.

Raw selectors are useful for debugging or temporary templates, but should not become the default style.

---

## Blocked Fields

Human templates must not render:

```txt
telemetryHistory
```

This includes both flattened and raw selector access:

```txt
<telemetryHistory>
<@evidence.telemetryHistory>
```

Reason: `telemetryHistory` can become large and belongs in raw audit/debug output, not compact human logs.

---

## Escaping Literal Angle Brackets

Because `<field>` is used for tags, literal angle brackets must be escaped.

Use:

```txt
&lt;
&gt;
&amp;
```

Example template:

```txt
CPU crossed &lt;warning&gt; threshold.
```

Rendered output:

```txt
CPU crossed <warning> threshold.
```

Rendered field values should also be escaped by default so process names, paths, window titles, or reasons cannot accidentally break template output.

---

## Supported Field Attributes

Attributes are written inside the tag:

```txt
<cpuPercent format="fixed:2" suffix="%">
```

### `optional`

Suppresses missing values.

```txt
User: <user optional="true">
```

If `user` is missing, the field renders as an empty string.

Supported values:

```txt
true
false
```

---

### `empty`

Fallback text for missing or empty values.

```txt
Flags: <activeFlags join=", " empty="none">
```

If `activeFlags` is empty:

```txt
Flags: none
```

---

### `join`

Joins array values.

```txt
Events: <events join=", " empty="none">
```

Example output:

```txt
Events: CPU_SPIKE, ACTION_RECOMMENDED
```

---

### `each`

Renders each array item using a repeated line format.

```txt
<reasons each="- {value}" empty="- none">
```

Example output:

```txt
- node.exe crossed the CPU spike threshold.
- No auto-action was taken in LIGHT mode.
```

`{value}` is replaced with the array entry.

---

### `max`

Limits array output.

```txt
<reasons each="- {value}" max="3" empty="- none">
```

Only the first three entries are rendered.

---

### `prefix`

Adds text before a rendered value.

```txt
Memory: <memoryMb prefix="~" suffix=" MB">
```

Example:

```txt
Memory: ~812.4 MB
```

---

### `suffix`

Adds text after a rendered value.

```txt
CPU: <cpuPercent suffix="%">
```

Example:

```txt
CPU: 38.6%
```

---

### `format`

Applies a built-in formatter.

Supported formats:

```txt
yes-no
upper
lower
json
epoch-time
fixed:N
```

Examples:

```txt
Safe auto-act: <safeToAutoAct format="yes-no">
CPU: <cpuPercent format="fixed:2" suffix="%">
Observed: <observedAtEpochMs format="epoch-time">
Mode: <mode format="lower">
```

Example output:

```txt
Safe auto-act: No
CPU: 38.62%
Observed: 03:12:44 AM
Mode: light
```

---

### `enum`

Only renders the field if the value matches one of the allowed values.

```txt
<mode enum="LIGHT|STANDARD">
```

If the value is not `LIGHT` or `STANDARD`, it renders as empty or uses `empty`.

---

### `ignore-case`

Makes `enum` matching case-insensitive.

```txt
<mode enum="light|standard" ignore-case="true">
```

Supported values:

```txt
true
false
```

---

### `modes`

Only renders a field for specific evaluation modes.

```txt
User: <user modes="SURVEILLANCE|FULL" optional="true">
```

This is useful when sharing sections across templates or composing reusable partials later.

---

## Attribute Summary

| Attribute     | Example                                  | Purpose                            |                                 |
|---------------|------------------------------------------|------------------------------------|---------------------------------|
| `optional`    | `<user optional="true">`                 | Hide missing values.               |                                 |
| `empty`       | `<activeFlags empty="none">`             | Fallback for empty values.         |                                 |
| `join`        | `<events join=", ">`                     | Join array values.                 |                                 |
| `each`        | `<reasons each="- {value}">`             | Render array entries line-by-line. |                                 |
| `max`         | `<reasons max="3">`                      | Limit array output.                |                                 |
| `prefix`      | `<memoryMb prefix="~">`                  | Add prefix.                        |                                 |
| `suffix`      | `<cpuPercent suffix="%">`                | Add suffix.                        |                                 |
| `format`      | `<cpuPercent format="fixed:2">`          | Format value.                      |                                 |
| `enum`        | `<severity enum="HIGH                    | CRITICAL">`                        | Render only matching values.    |
| `ignore-case` | `<mode enum="light" ignore-case="true">` | Case-insensitive enum match.       |                                 |
| `modes`       | `<user modes="SURVEILLANCE               | FULL">`                            | Render only for selected modes. |

---

## Common Selectors

These selectors are available for all evaluation modes:

```txt
mode
severity
action
safeToAutoAct
events
reasons
matchedRuleIds
```

---

## Light Selectors

Available in `LIGHT` and higher if registered globally:

```txt
observedAtEpochMs
pid
executableName
state

cpuPercent
memoryMb
threads
handles

activeFlags
```

Example:

```txt
Process
  PID: <pid>
  Name: <executableName>
  State: <state optional="true">

Telemetry
  CPU: <cpuPercent format="fixed:2" suffix="%">
  Memory: <memoryMb format="fixed:2" suffix=" MB">
  Threads: <threads>
  Handles: <handles>
```

---

## Standard Selectors

Available for `STANDARD`, `SURVEILLANCE`, and `FULL` evaluations:

```txt
parentPid
executionPath
commandLine

cpuSeconds
currentMb
workingSetMb
privateMemoryMb
virtualMemoryMb

readBytes
writeBytes

readBytesPerSecond
writeBytesPerSecond
totalBytesPerSecond

receiveBytesPerSecond
sendBytesPerSecond
networkTotalBytesPerSecond
connectionCount

startTime
uptimeSeconds

hasVisibleWindow
title

vitality
domain
```

Notes:

* `totalBytesPerSecond` refers to disk telemetry.
* `networkTotalBytesPerSecond` refers to network telemetry.
* Prefix ambiguous names with their domain when needed.

---

## Surveillance Selectors

Available for `SURVEILLANCE` and `FULL` evaluations where the data exists:

```txt
user

trustScore
sha256
knownPath
pathValue
signed
signatureValid
signaturePublisher
metadataPublisher
trustReasons

tcpConnectionCount
listeningPortCount
establishedConnectionCount

suspiciousFlags
policyNotes
```

Example:

```txt
Trust
  Score: <trustScore empty="unknown">
  Signed: <signed format="yes-no" empty="unknown">
  Signature valid: <signatureValid format="yes-no" empty="unknown">
  Publisher: <signaturePublisher empty="unknown">

Trust reasons
  <trustReasons each="- {value}" empty="- none">
```

---

## Full Selectors

Available for `FULL` evaluations:

```txt
gpuUsagePercent
gpuDedicatedMemoryMb
gpuSharedMemoryMb
gpuEngine

priorityClass

readOperationsCount
writeOperationsCount

parentExecutableName
parentPidFromEvidence
childCount

evidenceConnectionCount
evidenceTrustScore
```

`FULL` templates may include deeper process tree and evidence details, but should still avoid `telemetryHistory`.

---

## Example: `human.light.logfmt`

```txt
#task-sentinel/log-template mode=LIGHT format=human version=1

[TASK SENTINEL — <mode>]
Severity: <severity>
Action: <action>
Safe auto-act: <safeToAutoAct format="yes-no">

Process
  PID: <pid>
  Name: <executableName>
  State: <state optional="true">

Telemetry
  CPU: <cpuPercent format="fixed:2" suffix="%">
  Memory: <memoryMb format="fixed:2" suffix=" MB">
  Threads: <threads>
  Handles: <handles>

Classification
  Flags: <activeFlags join=", " empty="none">

Events
  <events each="- {value}" empty="- none">

Rules
  Matched: <matchedRuleIds join=", " empty="none">

Reasons
  <reasons each="- {value}" empty="- none">
```

---

## Example: `human.standard.logfmt`

```txt
#task-sentinel/log-template mode=STANDARD format=human version=1

[TASK SENTINEL — <mode>]
Severity: <severity>
Action: <action>
Safe auto-act: <safeToAutoAct format="yes-no">

Process
  PID: <pid>
  Parent PID: <parentPid empty="unknown">
  Name: <executableName>
  State: <state optional="true">
  Path: <executionPath empty="unknown">

Telemetry
  CPU: <cpuPercent format="fixed:2" suffix="%">
  Memory: <memoryMb format="fixed:2" suffix=" MB">
  Disk/sec: <totalBytesPerSecond format="fixed:0" suffix=" B/s">
  Network/sec: <networkTotalBytesPerSecond format="fixed:0" suffix=" B/s">
  Connections: <connectionCount empty="0">

Classification
  Vitality: <vitality empty="unknown">
  Domain: <domain empty="unknown">
  Flags: <activeFlags join=", " empty="none">

Window
  Visible: <hasVisibleWindow format="yes-no" empty="unknown">
  Title: <title optional="true">

Events
  <events each="- {value}" empty="- none">

Reasons
  <reasons each="- {value}" empty="- none">
```

---

## Example: `human.surveillance.logfmt`

```txt
#task-sentinel/log-template mode=SURVEILLANCE format=human version=1

[TASK SENTINEL — <mode>]
Severity: <severity>
Action: <action>
Safe auto-act: <safeToAutoAct format="yes-no">

Process
  PID: <pid>
  Parent PID: <parentPid empty="unknown">
  Name: <executableName>
  User: <user empty="unknown">
  Path: <executionPath empty="unknown">

Trust
  Score: <trustScore empty="unknown">
  Known path: <knownPath format="yes-no" empty="unknown">
  Signed: <signed format="yes-no" empty="unknown">
  Signature valid: <signatureValid format="yes-no" empty="unknown">
  Signature publisher: <signaturePublisher empty="unknown">
  Metadata publisher: <metadataPublisher empty="unknown">

Network
  Connections: <connectionCount empty="0">
  TCP: <tcpConnectionCount empty="0">
  Listening ports: <listeningPortCount empty="0">
  Established: <establishedConnectionCount empty="0">

Evidence
  Suspicious flags: <suspiciousFlags join=", " empty="none">
  Policy notes:
  <policyNotes each="- {value}" empty="- none">

Trust reasons
  <trustReasons each="- {value}" empty="- none">

Reasons
  <reasons each="- {value}" empty="- none">
```

---

## Example: `human.full.logfmt`

```txt
#task-sentinel/log-template mode=FULL format=human version=1

[TASK SENTINEL — <mode>]
Severity: <severity>
Action: <action>
Safe auto-act: <safeToAutoAct format="yes-no">

Process
  PID: <pid>
  Parent PID: <parentPid empty="unknown">
  Name: <executableName>
  User: <user empty="unknown">
  State: <state optional="true">
  Path: <executionPath empty="unknown">

Resources
  CPU seconds: <cpuSeconds format="fixed:2">
  Memory: <memoryMb format="fixed:2" suffix=" MB">
  Working set: <workingSetMb format="fixed:2" suffix=" MB" empty="unknown">
  Threads: <threads>
  Handles: <handles>
  Priority: <priorityClass empty="unknown">

Disk
  Read bytes: <readBytes>
  Write bytes: <writeBytes>
  Read/sec: <readBytesPerSecond format="fixed:0" suffix=" B/s">
  Write/sec: <writeBytesPerSecond format="fixed:0" suffix=" B/s">
  Total/sec: <totalBytesPerSecond format="fixed:0" suffix=" B/s">

Network
  Receive/sec: <receiveBytesPerSecond format="fixed:0" suffix=" B/s">
  Send/sec: <sendBytesPerSecond format="fixed:0" suffix=" B/s">
  Total/sec: <networkTotalBytesPerSecond format="fixed:0" suffix=" B/s">
  Connections: <connectionCount empty="0">

GPU
  Usage: <gpuUsagePercent format="fixed:2" suffix="%" empty="unknown">
  Engine: <gpuEngine empty="unknown">

Tree Evidence
  Parent: <parentExecutableName empty="unknown">
  Children: <childCount empty="0">

Trust
  Score: <trustScore empty="unknown">
  Signed: <signed format="yes-no" empty="unknown">
  Signature valid: <signatureValid format="yes-no" empty="unknown">
  Publisher: <signaturePublisher empty="unknown">

Events
  <events each="- {value}" empty="- none">

Reasons
  <reasons each="- {value}" empty="- none">
```

---

## Renderer Behavior

The renderer should follow this flow:

```txt
template file
  -> parse directive
  -> validate mode
  -> parse body tokens
  -> resolve selectors
  -> apply rules
  -> format values
  -> escape rendered values
  -> output human log
```

If a selector is unknown, the renderer should fail loudly unless the field is intentionally optional and the implementation chooses to allow unknown optional fields.

Recommended behavior:

| Case                                         | Behavior                                         |
|----------------------------------------------|--------------------------------------------------|
| Missing directive                            | Throw error.                                     |
| Invalid mode                                 | Throw error.                                     |
| Template mode does not match evaluation mode | Throw error.                                     |
| Unknown selector                             | Throw error.                                     |
| Missing value with `optional="true"`         | Render empty.                                    |
| Missing value with `empty="..."`             | Render fallback.                                 |
| Missing value without fallback               | Render empty or throw, depending on strict mode. |
| Forbidden selector                           | Throw error.                                     |

---

## Selector Compatibility

Some selectors only exist in higher modes.

For example, `parentPid` does not exist in `LIGHT`, and trust fields do not exist in `LIGHT` or `STANDARD`.

Selector registration should be mode-aware.

Recommended model:

```ts
interface LogSelectorDefinition {
    modes: PolicyEvaluationMode[];
    resolve: SelectorResolver;
}
```

If a selector is requested in an incompatible mode, return `undefined` or throw a helpful error depending on renderer strictness.

---

## Suggested Directory Layout

```txt
apps/observer-cli/
  src/
    logging/
      templates/
        human.light.logfmt
        human.standard.logfmt
        human.surveillance.logfmt
        human.full.logfmt
```

---

## Human Logs vs Raw Logs

Do not use `.logfmt` templates for durable raw scan history.

Recommended split:

```txt
human-live      -> rendered .logfmt output
bot-summary     -> grouped event digest
bot-action      -> stable action/evaluation contract
debug           -> raw PolicyEvaluationResult[]
audit           -> durable append-only JSONL records
```

This keeps console output readable while preserving full structured records elsewhere.

---

## Design Rules

1. Keep templates human-readable.
2. Prefer flattened selectors to raw object paths.
3. Do not expose `telemetryHistory` in human logs.
4. Escape literal `<`, `>`, and `&`.
5. Escape rendered values by default.
6. Keep `LIGHT` compact.
7. Use `STANDARD` for normal observer output.
8. Use `SURVEILLANCE` for trust/security review.
9. Use `FULL` only for deep inspection.
10. Store raw policy evaluation records separately from human logs.

---

## Minimal Valid Template

```txt
#task-sentinel/log-template mode=LIGHT format=human version=1

<executableName> — <severity> — <action>
```
