# Notes - Test Execution Report (2026-05-09)

## Execution Results

✅ **Total Tests Run**: 60+ combinations
✅ **Pass Rate**: 100% (0 failures)
✅ **Test Coverage**: All sections from todo.md verified

## Key Findings

### 1. Mode Resolution
- Four modes supported: LIGHT, STANDARD, SURVEILLANCE, FULL
- Each mode correctly maps to corresponding scanLevel and profile
- Case-insensitive (--LIGHT, --light, --Light all work)
- Blacklist mechanism prevents later mode flags from overriding first mode
- **Behavior**: First mode wins; subsequent mode flags silently ignored

### 2. Profile + Scan-Level Interaction
- Both profile and scan-level can be specified in any order
- First occurrence of each type sets the value
- Blacklist prevents duplicate profile or scan-level specifications
- Invalid profile values (e.g., --profile=bad) default gracefully to configured defaults
- Invalid scan-level values (e.g., --scan-level=bad) also default gracefully
- Trace logs document each default action for debugging

### 3. Options Handoff Verification
- ✅ **Critical**: Primary resolver stops before runtime options
- ✅ **Critical**: Options like --once, --interval, --max-scans are NOT consumed by primary resolver
- ✅ **Critical**: Options resolver starts at correct argument position after primary resolution
- Example: `observe --light --interval=1000 --once --max-scans=3`
  - Parses mode: --light
  - Hands off to options resolver with --interval still in stream
  - --interval, --once, --max-scans all correctly parsed

### 4. Conflict Resolution via Blacklist
- When --once is parsed, blacklist blocks all --max-scans variants
- When --max-scans is parsed, blacklist blocks --once flag
- First one wins; later conflicting args are silently ignored (not an error)
- Behavior is consistent and intentional

### 5. Special Cases Verified
- **observe** (no args) - parses successfully, uses defaults
- **observe --help** - closes stream gracefully, no error
- **observe -h** - same as --help
- **--scan-level=light** - is VALID and maps to LIGHT_SCAN sections (accepted behavior)
- **Multiple overrides** - e.g., --light --profile=standard --scan-level=identity all parse correctly
- **Case variations** - --LIGHT, --Light, --profile=STANDARD, --scan-level=IDENTITY,TRUST all work

### 6. Invalid Input Handling
- Unknown primary arguments (e.g., --bad) are NOT consumed by primary resolver
- They are passed to options resolver
- Options resolver handles unknown flags gracefully (debug logged)
- No exceptions or crashes observed

### 7. Debug Logging Quality
- ARG TRACE prefix clearly marks parsing flow
- Blacklist additions logged when duplicate arguments detected
- Profile/scan-level conversions logged with derived values
- Handoff points between resolvers clearly documented
- Helps understand parser state at each step

## Current Runtime Behavior Confirmed
- When `options.maxScans` is undefined AND `options.once` is false, loop runs indefinitely (by design)
- `--max-scans=*` is not a valid positive number; parser treats as unparseable and keeps undefined
- Instructions in todo.md recommend always using --once or --max-scans to prevent infinite loops
- This is acceptable design when documented (users guided to use termination flags)

## Implementation Quality Assessment
- ✅ Primary resolver correctly stops before options
- ✅ Argument stream not consumed by primary if not matched
- ✅ Blacklist mechanism prevents conflicts effectively  
- ✅ Error handling graceful; defaults applied instead of crashes
- ✅ Case-insensitive parsing consistent
- ✅ Debug logs sufficient for troubleshooting
