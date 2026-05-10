## PRD: Process Scan Log Storage & Rotation

### Goal

Implement a durable process scan logging system that records `PolicyEvaluationResult` output over time for debugging, audit, bot review, and future action-package execution.

This is **not** intended to be human-readable output. Human logs remain sanitized and compact.

---

## Problem

Task Sentinel currently produces useful structured scan output, but raw debug JSON can become large quickly.

Example:

```txt
Initial scan: ~289 KB
Normal LIGHT scan with 60–100 changes: ~58 KB
```

This data is valuable for tracking past process activity, reviewing policy decisions, and feeding future action packages. However, storing it as one growing pretty-printed log file would become inefficient and hard to query or recover.

---

## Requirements

### 1. Store scan logs as structured records

Each scan should include a scan-level envelope:

```ts
interface ProcessScanLog {
  scanId: string;
  startedAtEpochMs: number;
  completedAtEpochMs: number;
  durationMs: number;
  mode: PolicyEvaluationMode;

  counts: {
    previous: number;
    current: number;
    changed: number;
  };

  evaluations: PolicyEvaluationResult[];
}
```

### 2. Prefer JSONL for persisted logs

Use JSONL rather than pretty JSON blocks.

Benefits:

```txt
append-friendly
stream-friendly
recoverable after partial writes
easy to compress
easy for bots/tools to parse
one event per line
```

Recommended record types:

```ts
type ScanLogRecord =
  | { type: 'SCAN_HEADER'; scan: Omit<ProcessScanLog, 'evaluations'> }
  | { type: 'EVALUATION'; scanId: string; evaluation: PolicyEvaluationResult };
```

---

## Log Layout

Use date folders with rotated JSONL files:

```txt
logs/
  scans/
    2026-05-07/
      scan-0001.jsonl
      scan-0002.jsonl
      scan-0003.jsonl.gz
```

---

## Rotation Strategy

Use **size-based rotation as the primary rule**.

Recommended starting config:

```ts
const LOG_ROTATION = {
  maxBytes: 10 * 1024 * 1024,
  folderGranularity: 'day',
  compressRotatedFiles: true,
};
```

Rotate when:

```txt
file >= 10 MB
OR
day changes
```

Optional later:

```txt
rotate on hour boundary too
```

But hourly rotation should be secondary, not primary.

---

## Rejected Option: 2 MB Rotation

A 2 MB limit is probably too small.

Given a normal loop around `58 KB`:

```txt
2 MB / 58 KB ≈ 35 scan loops
```

At fast intervals, that creates too many files.

Use `5–10 MB` as the better starting range.

---

## Output Modes

Keep these concerns separate:

```txt
human-live      -> compact sanitized log
bot-summary     -> grouped event digest
bot-action      -> stable action/evaluation contract
debug           -> raw PolicyEvaluationResult[]
audit           -> durable append-only JSONL records
```

---

## Acceptance Criteria

* Scan logs are written as structured JSONL.
* Logs are grouped by date.
* Files rotate when they exceed configured size.
* Rotated files may be gzip-compressed.
* Human console output remains compact.
* Raw policy evaluation data remains available for bot/action/audit consumers.
* Partial log writes do not corrupt the entire history.

---

## Future Enhancements

* Retention policy: delete/archive logs after N days.
* Compression worker for old files.
* SQLite-backed indexed scan history.
* Query CLI:

```txt
task-sentinel logs --since 2h --process node.exe
task-sentinel logs --severity HIGH
task-sentinel logs --action REQUIRE_CONFIRMATION
```

* Bot-readable summaries generated from JSONL history.
