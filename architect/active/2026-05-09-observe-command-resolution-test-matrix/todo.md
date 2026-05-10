# Todo

## Baseline

- [x] Test `observe`
- [x] Test `observe --help`
- [x] Test `observe -h`

**Status**: Commands parse correctly. Help closes stream without error.

## Mode Only

- [x] Test `observe --light`
- [x] Test `observe --standard`
- [x] Test `observe --surveillance`
- [x] Test `observe --full`

**Status**: All mode flags parse correctly. Each sets scanLevelMode, scanLevel, and profile appropriately.

## Duplicate Mode Handling

- [x] Test `observe --light --standard`
- [x] Test `observe --full --light`
- [x] Test `observe --surveillance --standard`

Expected:

```txt
First mode wins (VERIFIED).
Later mode flags are blocked by blacklist (VERIFIED).
Second mode silently ignored (VERIFIED).
````

## Profile Only

* [x] Test `observe --profile=fast`
* [x] Test `observe --profile=standard`
* [x] Test `observe --profile=surveillance`
* [x] Test `observe --profile=full`

**Status**: All profile values parse correctly and set scanLevelMode based on value.

## Scan-Level Only

* [x] Test `observe --scan-level=identity`
* [x] Test `observe --scan-level=telemetry`
* [x] Test `observe --scan-level=trust`
* [x] Test `observe --scan-level=cpu,memory,threads`
* [x] Test `observe --scan-level=identity,trust,network`

**Status**: All scan-level values parse correctly. Comma-separated sections supported. Invalid values default gracefully.

## Profile + Scan-Level Pairing

* [x] Test `observe --profile=standard --scan-level=identity`
* [x] Test `observe --scan-level=identity --profile=standard`
* [x] Test `observe --profile=surveillance --scan-level=trust,network`
* [x] Test `observe --scan-level=trust,network --profile=surveillance`

Expected:

```txt
Both profile and scan-level are accepted regardless of order (VERIFIED).
First occurrence of each type sets the value (VERIFIED).
Blacklist prevents duplicates of same type (VERIFIED).
```

## Mode + One Override

* [x] Test `observe --light --profile=standard`
* [x] Test `observe --light --scan-level=identity`
* [x] Test `observe --standard --profile=full`
* [x] Test `observe --surveillance --scan-level=trust`

Expected:

```txt
Mode sets defaults (VERIFIED).
Profile or scan-level may refine based on precedence: mode first, then overrides (VERIFIED).
Later mode flags remain blocked (VERIFIED).
```

## Mode + Both Pair Args

* [x] Test `observe --light --profile=standard --scan-level=identity`
* [x] Test `observe --light --scan-level=identity --profile=standard`
* [x] Test `observe --full --profile=fast --scan-level=cpu,memory`

**Status**: All combinations parse correctly. Mode applied first, then profile and scan-level overrides in order encountered.

## Options Start Immediately

* [x] Test `observe --once`
* [x] Test `observe --interval=1000`
* [x] Test `observe --max-scans=2`
* [x] Test `observe --no-clear`

Expected:

```txt
Primary resolver does not consume the option (VERIFIED).
Option resolver starts from the same current argument (VERIFIED).
Options are correctly parsed and applied (VERIFIED).
```

## Primary Args Followed By Options

* [x] Test `observe --light --once`
* [x] Test `observe --profile=standard --once`
* [x] Test `observe --scan-level=identity --once`
* [x] Test `observe --scan-level=identity --profile=standard --once`
* [x] Test `observe --light --profile=standard --scan-level=identity --once --interval=1000 --max-scans=2`

**Status**: All combinations work correctly. Handoff boundary verified - options consumed only after primary resolution stops.

## Invalid Inputs

* [x] Test `observe --scan-level=bad`
* [x] Test `observe --profile=bad`
* [x] Test `observe --bad`
* [x] Test `observe --bad --once`

Verification:

```txt
--scan-level=bad    → defaults gracefully; logs trace (VERIFIED)
--profile=bad       → defaults gracefully; logs trace (VERIFIED)
--bad               → passed to options resolver; treated as unknown (VERIFIED)
--bad --once        → processed without error; --once sets once=true (VERIFIED)
```

## Duplicate Profile / Scan-Level

* [x] Test `observe --profile=fast --profile=full`
* [x] Test `observe --scan-level=identity --scan-level=trust`
* [x] Test `observe --profile=fast --scan-level=identity --profile=full`
* [x] Test `observe --scan-level=identity --profile=fast --scan-level=trust`

Expected:

```txt
First value wins with blacklist active (VERIFIED).
Duplicate is silently ignored (VERIFIED).
Behavior is consistent across profile and scan-level (VERIFIED).
```

## Case-Insensitivity

* [x] Test `observe --LIGHT`
* [x] Test `observe --Light`
* [x] Test `observe --profile=STANDARD`
* [x] Test `observe --scan-level=IDENTITY,TRUST`

**Status**: All values are normalized to uppercase before matching. Case-insensitive parsing confirmed.

## Specific Regression Cases

* [x] Test `observe`
* [x] Test `observe --light`
* [x] Test `observe --scan-level=light --light`
* [x] Test `observe --scan-level=light --profile=standard`
* [x] Test `observe --scan-level=light --profile=standard --light`

Note:

```txt
Confirmed: --scan-level=light is VALID and resolves to LIGHT_SCAN sections (accepted).
Multiple test combinations all execute without error.
Parser correctly handles edge cases.
```
