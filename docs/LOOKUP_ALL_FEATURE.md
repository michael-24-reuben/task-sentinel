# lookup-all Feature Documentation

## Overview
The `--lookup-all` argument enables filtering of processes in `Get-ProcessRows.ps1` by multiple criteria simultaneously. Only processes matching **all** specified criteria are included in the output.

## Usage

### Basic Syntax
```powershell
# PowerShell script with lookup filter
powershell -File Get-ProcessRows.ps1 --lookup-all="pid:1234,name:explorer,user:SYSTEM"
```

### Supported Criteria Keys
- `pid` (or `id`) - Process ID
- `name` - Process name
- `parentid` - Parent process ID
- `user` - Process user/owner
- `executionpath` - Full path to executable
- `commandline` - Full command line
- Any other property on the process object (case-insensitive)

### Examples

#### Single Criterion
Find process by PID only:
```powershell
Get-ProcessRows.ps1 --lookup-all="pid:1221"
```

#### Multiple Criteria (AND logic)
Find explorer process owned by SYSTEM:
```powershell
Get-ProcessRows.ps1 --lookup-all="name:explorer,user:SYSTEM"
```

#### Complex Filter
Find processes by name, parent ID, and execution path:
```powershell
Get-ProcessRows.ps1 --lookup-all="name:chrome,parentid:4500,executionpath:C:\Program Files\Google\Chrome\Application\chrome.exe"
```

## Implementation Details

### Parsing Logic
1. The `--lookup-all` argument accepts comma-separated key:value pairs
2. Each pair is parsed using the regex pattern: `^(.+?):(.+)$`
3. Keys are normalized to lowercase for case-insensitive matching
4. Values are preserved as-is for matching

### Matching Algorithm
- All criteria **must** match (AND logic) for a process to be included
- String comparisons are case-sensitive for values
- If a process lacks a requested property, it is excluded
- Returns empty array if no processes match

### Performance
- Lookup filtering runs **after** all data collection
- Uses efficient hashtable-based criteria lookup
- Minimal overhead (O(n) where n = process count)

### Interaction with Other Flags
The `--lookup-all` filter works independently of collection profile and scan level flags:

```bash
# Collect minimal data for only specific process
Get-ProcessRows.ps1 --profile=SURVEILLANCE --scan-level=LIGHT --lookup-all="pid:1221"

# Collect full telemetry for processes matching criteria
Get-ProcessRows.ps1 --include-all --lookup-all="name:svchost,user:NETWORK SERVICE"
```

## Logging
When `--enable-logging` is set, the filter reports:
- The parsed criteria (in JSON format)
- Number of matches found
- Total processes that were scanned

Example log output:
```
[14:35:22.120] [INFO] Applying lookup filter with criteria: {"pid":"1221","name":"explorer"}
[14:35:22.130] [INFO] Lookup filter matched 1 of 247 processes
```

## Error Handling
- Invalid key:value syntax pairs are silently ignored
- Missing properties on a process cause exclusion (not error)
- Empty lookup criteria results in all processes being returned
- Malformed arguments default to no filtering

## Integration Points

### From PowerShell Script Perspective
- `Get-LookupAllArg()` - Extracts the `--lookup-all` argument
- `$lookupCriteria` - Parsed hashtable of criteria
- `Test-ProcessMatchesLookup()` - Evaluates if a process matches all criteria
- Filtering applied at line 813-829, before JSON output

### From TypeScript Caller
The Windows adapter in `@task-sentinel/collector` can pass this flag:
```typescript
const args = [
  '--include-execution-path',
  '--lookup-all=pid:1234,name:explorer'
];
// Adapter invokes Get-ProcessRows.ps1 with these arguments
```

## Future Enhancements
- Regex pattern matching support: `--lookup-all="name:/^sys.*host$/"`
- OR logic option: `--lookup-any="pid:100,pid:200"` (match any)
- Negation support: `--lookup-all="name:!explorer"` (excludes matching)

