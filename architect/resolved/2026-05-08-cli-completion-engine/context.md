# Context

Task Sentinel is moving toward a structured CLI with commands such as:

```txt
task-sentinel observe
task-sentinel logs
task-sentinel completion powershell
````

The `observe` command currently has arguments such as:

```txt
--LIGHT
--STANDARD
--SURVEILLANCE
--FULL
--scan-level=<value>
--profile=<value>
--interval=<number>
--sample-window=<number>
--max-scans=<number>
--once
--cpu-spike=<number>
--memory-surge=<number>
--no-clear
--require-admin
```

The user created the completion grammar file here:

```txt
apps/observer-cli/src/completion/task-sentinel.completion.json
```

The reusable implementation should live here:

```txt
packages/cli-completion
```

This follows the project’s modular package direction. Previous repo planning separates reusable packages from app-specific entrypoints, with package areas such as collector, classifier, policy-engine, ledger, security, and action-engine.

The architect directory is intended for resumable implementation drafts, PRDs, context, todos, and future work records. It is explicitly broader than an issues folder and should make project work resumable by a human or agent without the original chat history.

## Design Notes

The completion engine should not know Task Sentinel process policy concepts.

It should only know:

* completion spec
* command tokens
* current cursor token
* groups
* options
* values
* shell rendering

Task Sentinel-specific concepts like scan modes, scan fields, profiles, and observer options should remain data in the JSON file.

## Related Future Work

A future CLI command can expose:

```txt
task-sentinel completion powershell
```

That command can load the JSON spec and print the rendered PowerShell completion script.

Possible future shells:

```txt
bash
zsh
fish
```
