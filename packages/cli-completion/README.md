# CLI Completion Engine

A reusable shell completion engine for Task Sentinel and other CLI applications.

## Overview

The CLI Completion Engine provides a generic framework for generating shell completion suggestions based on a completion specification JSON file. It supports multiple sequence types, nested groups, value completions, and filtering by prefix.

## Features

- ✅ **Generic & Reusable**: Not hardcoded to Task Sentinel - works with any CLI spec
- ✅ **Nested Groups**: Supports complex group hierarchies (e.g., `field.profile`, `field.options`)
- ✅ **Value Completion**: Suggests enum and valueset values for options
- ✅ **Prefix Filtering**: Filters suggestions by partial input
- ✅ **Multiple Sequence Types**: Supports `choice`, `one`, `many`, and `oneOrMore` sequence nodes
- ✅ **Shell Rendering**: Includes PowerShell completion script generation
- ✅ **Validation**: Built-in spec validation with error reporting

## Quick Start

### Loading & Validating a Spec

```typescript
import {
  loadCompletionSpec,
  validateCompletionSpec,
  assertValidCompletionSpec,
} from '@task-sentinel/cli-completion';

// Load from file
const spec = loadCompletionSpec('path/to/completion.json');

// Validate
const errors = validateCompletionSpec(spec);
if (errors.length > 0) {
  console.error('Validation errors:', errors);
}

// Or use assertion form
assertValidCompletionSpec(spec);
```

### Getting Completions

```typescript
import { suggestCompletions, CompletionEngine } from '@task-sentinel/cli-completion';

const spec = loadCompletionSpec('path/to/completion.json');

// Quick completion
const suggestions = suggestCompletions(spec, 'task-sentinel observe --');

// Or use engine directly for more control
const engine = new CompletionEngine(spec);
const suggestions = engine.suggest('task-sentinel observe --scan-level=');
```

### Generating PowerShell Completions

```typescript
import { renderPowerShellCompletion } from '@task-sentinel/cli-completion';

const spec = loadCompletionSpec('path/to/completion.json');
const script = renderPowerShellCompletion(spec);
console.log(script);
```

## Completion Spec Format

### Top-Level Structure

```json
{
  "program": "task-sentinel",
  "commands": {
    "observe": { ... }
  }
}
```

### Command Specification

```json
{
  "observe": {
    "usage": "task-sentinel observe [mode] [options]",
    "sequence": [ ... ],
    "groups": { ... },
    "valueSets": { ... }
  }
}
```

### Sequence Nodes

Define the order and type of arguments:

```json
"sequence": [
  {
    "kind": "one",
    "required": false,
    "accepts": ["mode"]
  },
  {
    "kind": "many",
    "required": false,
    "accepts": ["options"]
  }
]
```

**Supported kinds:**
- `choice` - Exactly zero or one item from the accepts list
- `one` - Exactly zero or one item from the accepts list (alias for choice)
- `many` - Zero or more items (repeatable)
- `oneOrMore` - One or more items (repeatable)

### Groups

Define categories of options or flags:

```json
"groups": {
  "mode": {
    "description": "Scan mode shortcuts",
    "type": "flag",
    "exclusive": true,
    "items": [
      {
        "name": "--LIGHT",
        "description": "Light scan"
      }
    ]
  },
  "options": {
    "description": "Runtime options",
    "type": "option",
    "items": [
      {
        "name": "--interval",
        "description": "Scan interval in ms",
        "value": {
          "kind": "number"
        }
      },
      {
        "name": "--once",
        "description": "Run once and exit"
      }
    ]
  }
}
```

**Group type:**
- `flag` - Boolean flags (no values)
- `option` - Options that take values
- `mixed` - Mix of flags and options

### Value Specifications

Options can have values from enums or valuesets:

```json
{
  "name": "--scan-level",
  "value": {
    "kind": "enum",
    "source": "scanLevelValues"
  },
  "enums": [
    {
      "value": "identity",
      "description": "Basic info only"
    },
    "telemetry"
  ]
}
```

### ValueSets

Reusable value lists:

```json
"valueSets": {
  "scanLevelValues": [
    "identity",
    "telemetry",
    "resources",
    "trust"
  ]
}
```

## Example: Observer CLI Completion

See `apps/observer-cli/src/completion/task-sentinel.completion.json` for the full example.

## API Reference

### `loadCompletionSpec(filePath: string): CompletionSpec`

Load a completion spec from a JSON file.

### `parseCompletionSpec(jsonString: string): CompletionSpec`

Parse a completion spec from a JSON string.

### `validateCompletionSpec(spec: unknown): ValidationError[]`

Validate a spec and return errors (if any).

### `assertValidCompletionSpec(spec: unknown): asserts spec is CompletionSpec`

Assert that a spec is valid (throws if not).

### `CompletionEngine`

Main completion suggestion engine.

```typescript
const engine = new CompletionEngine(spec);
const suggestions = engine.suggest(commandLine, cursorPosition?);
```

### `suggestCompletions(spec: CompletionSpec, commandLine: string, cursorPosition?: number): CompletionSuggestion[]`

Helper function for quick suggestions.

### `normalizeTokens(commandLine: string): string[]`

Tokenize a command line string.

### `analyzeTokens(commandLine: string, cursorPosition?: number): TokenAnalysis`

Analyze tokens and determine completion context.

### `parseOptionToken(token: string): { name: string; value?: string }`

Parse an option token (e.g., `--option=value`).

### `renderPowerShellCompletion(spec: CompletionSpec, functionName?: string): string`

Generate a PowerShell completion script.

### `generatePowerShellProfileSnippet(spec: CompletionSpec, scriptPath?: string): string`

Generate a PowerShell profile snippet for installing completions.

## Types

### `CompletionSuggestion`

```typescript
interface CompletionSuggestion {
  label: string;
  description?: string;
  type: 'command' | 'flag' | 'option' | 'value';
  value?: string;
}
```

### `TokenAnalysis`

```typescript
interface TokenAnalysis {
  tokens: string[];
  currentToken: string;
  isValueContext: boolean;
  optionName?: string;
  optionPrefix?: string;
}
```

## Future Enhancements

- [ ] Bash completion script renderer
- [ ] Zsh completion script renderer
- [ ] Fish completion script renderer
- [ ] Dynamic completion from runtime config
- [ ] Shell descriptions in suggestions
- [ ] JSON pointer-based error reporting
- [ ] Help output generation from spec

## Contributing

When modifying the completion engine:

1. Keep the engine generic - no Task Sentinel-specific logic
2. Update types in `src/types.ts` if adding new concepts
3. Add validation rules in `src/validateCompletionSpec.ts`
4. Update smoke tests in the root test file
5. Run `npm run build && npm run typecheck`

