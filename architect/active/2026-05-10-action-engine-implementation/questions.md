# Open Questions

## Auto-kill behavior

Can `AUTO_KILL` ever execute without visible user confirmation?

Recommended answer:

```txt
Not in MVP.
```

Later answer:

```txt
Only for USER_LAND, no visible window, no AFK, explicit matching rule, fresh PID identity, and high-confidence evidence.
```

## Notification implementation

What implementation should power actionable Windows notifications?

Options:

```txt
Windows App SDK bridge
PowerShell notification bridge
small native companion process
console fallback only
```

Required capability:

```txt
button click -> planId + user decision -> running observer
```

## Timeout defaults

What happens if the user ignores a prompt?

Recommended:

```txt
REQUEST_CONFIRMATION timeout -> MONITOR or DEFERRED
COUNTDOWN_CONFIRMATION timeout -> CANCEL unless explicitly configured
AFK timeout -> never kill
```

## Ledger ownership

Should action-engine mutate the user decision ledger?

Recommended:

```txt
No. It emits receipts/events.
packages/ledger owns durable rule writes.
```

## Process tree cleanup

Should action-engine kill process trees?

Recommended:

```txt
Not in MVP.
Show parent/child context only.
Terminate one PID at a time until tree cleanup is mature.
```

## Quarantine

What does quarantine mean for a running process?

Potential meanings:

```txt
terminate process
move executable
block future execution
create deny rule
isolate network
```

Recommended:

```txt
Do not implement quarantine until the security package and privileged helper exist.
```
