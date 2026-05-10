# Todo

## Baseline

- [ ] Test `observe`
- [ ] Test `observe --help`
- [ ] Test `observe -h`

## Mode Only

- [ ] Test `observe --light`
- [ ] Test `observe --standard`
- [ ] Test `observe --surveillance`
- [ ] Test `observe --full`

## Duplicate Mode Handling

- [ ] Test `observe --light --standard`
- [ ] Test `observe --full --light`
- [ ] Test `observe --surveillance --standard`

Expected:

```txt
First mode wins.
Later mode flags are ignored or blocked.
````

## Profile Only

* [ ] Test `observe --profile=fast`
* [ ] Test `observe --profile=standard`
* [ ] Test `observe --profile=surveillance`
* [ ] Test `observe --profile=full`

## Scan-Level Only

* [ ] Test `observe --scan-level=identity`
* [ ] Test `observe --scan-level=telemetry`
* [ ] Test `observe --scan-level=trust`
* [ ] Test `observe --scan-level=cpu,memory,threads`
* [ ] Test `observe --scan-level=identity,trust,network`

## Profile + Scan-Level Pairing

* [ ] Test `observe --profile=standard --scan-level=identity`
* [ ] Test `observe --scan-level=identity --profile=standard`
* [ ] Test `observe --profile=surveillance --scan-level=trust,network`
* [ ] Test `observe --scan-level=trust,network --profile=surveillance`

Expected:

```txt
Both profile and scan-level are accepted regardless of order.
```

## Mode + One Override

* [ ] Test `observe --light --profile=standard`
* [ ] Test `observe --light --scan-level=identity`
* [ ] Test `observe --standard --profile=full`
* [ ] Test `observe --surveillance --scan-level=trust`

Expected:

```txt
Mode sets defaults.
Profile or scan-level may refine the command depending on precedence rules.
Later mode flags remain blocked.
```

## Mode + Both Pair Args

* [ ] Test `observe --light --profile=standard --scan-level=identity`
* [ ] Test `observe --light --scan-level=identity --profile=standard`
* [ ] Test `observe --full --profile=fast --scan-level=cpu,memory`

## Options Start Immediately

* [ ] Test `observe --once`
* [ ] Test `observe --interval=1000`
* [ ] Test `observe --max-scans=2`
* [ ] Test `observe --no-clear`

Expected:

```txt
Primary resolver does not consume the option.
Option resolver starts from the same current argument.
```

## Primary Args Followed By Options

* [ ] Test `observe --light --once`
* [ ] Test `observe --profile=standard --once`
* [ ] Test `observe --scan-level=identity --once`
* [ ] Test `observe --scan-level=identity --profile=standard --once`
* [ ] Test `observe --light --profile=standard --scan-level=identity --once --interval=1000 --max-scans=2`

## Invalid Inputs

* [ ] Test `observe --scan-level=bad`
* [ ] Test `observe --profile=bad`
* [ ] Test `observe --bad`
* [ ] Test `observe --bad --once`

Expected recommendation:

```txt
--scan-level=bad -> warn/default or reject
--profile=bad    -> warn/default or reject
--bad            -> pass to options resolver, then reject as unknown option
```

## Duplicate Profile / Scan-Level

* [ ] Test `observe --profile=fast --profile=full`
* [ ] Test `observe --scan-level=identity --scan-level=trust`
* [ ] Test `observe --profile=fast --scan-level=identity --profile=full`
* [ ] Test `observe --scan-level=identity --profile=fast --scan-level=trust`

Expected:

```txt
First value wins, or duplicate is rejected.
Behavior should be consistent and intentional.
```

## Case-Insensitivity

* [ ] Test `observe --LIGHT`
* [ ] Test `observe --Light`
* [ ] Test `observe --profile=STANDARD`
* [ ] Test `observe --scan-level=IDENTITY,TRUST`

## Specific Regression Cases

* [ ] Test `observe`
* [ ] Test `observe --light`
* [ ] Test `observe --scan-level=light --light`
* [ ] Test `observe --scan-level=light --profile=standard`
* [ ] Test `observe --scan-level=light --profile=standard --light`

Note:

```txt
Confirm whether --scan-level=light is intentionally valid.
If light is only a mode, this should be treated as invalid scan-level input.
```
