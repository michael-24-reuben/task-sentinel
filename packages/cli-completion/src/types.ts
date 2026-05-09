/**
 * Core types for the CLI completion engine.
 *
 * These types define the shape of completion specifications and related structures
 * used by the suggestion engine to generate shell completion candidates.
 */

export interface CompletionSpec {
  program: string;
  commands: Record<string, CompletionCommandSpec>;
}

export interface CompletionCommandSpec {
  usage: string;
  sequence: CompletionSequenceNode[];
  groups: Record<string, CompletionGroup>;
  valueSets?: Record<string, string[]>;
}

export type CompletionSequenceNode =
  | CompletionChoiceNode
  | CompletionOneNode
  | CompletionManyNode
  | CompletionOneOrMoreNode;

export interface CompletionChoiceNode {
  kind: 'choice';
  required?: boolean;
  accepts: Array<string | CompletionInlineGroup>;
  slot?: string; // optional slot name
}

export interface CompletionOneNode {
  kind: 'one';
  required?: boolean;
  accepts: Array<string | CompletionInlineGroup>;
  slot?: string; // optional slot name
}

export interface CompletionManyNode {
  kind: 'many' | 'oneOrMore'; // oneOrMore is legacy variant
  required?: boolean;
  accepts: string[];
  slot?: string; // optional slot name
}

export interface CompletionOneOrMoreNode {
  kind: 'oneOrMore';
  required?: boolean;
  accepts: Array<string | CompletionInlineGroup>;
  slot?: string; // optional slot name
}

export interface CompletionInlineGroup {
  kind: 'group';
  operator: 'or';
  accepts: string[];
}

export interface CompletionGroup {
  description?: string;
  type: 'flag' | 'option' | 'mixed';
  exclusive?: boolean;
  items: CompletionItem[];
  [key: string]: unknown; // Allow flexible nesting (for nested groups like `profile` inside `field`)
}

export interface CompletionItem {
  name: string;
  description?: string;
  value?: CompletionValueSpec;
  enums?: Array<{ value: string; description?: string } | string>;
}

export interface CompletionValueSpec {
  kind: 'enum' | 'number' | 'string';
  source?: string; // Reference to valueSets (e.g., "scanLevelValues")
}

/**
 * Normalized representation of a completion suggestion.
 */
export interface CompletionSuggestion {
  label: string;
  description?: string;
  type: 'command' | 'flag' | 'option' | 'value';
  value?: string; // The actual value to insert
}

/**
 * Token analysis result.
 */
export interface TokenAnalysis {
  tokens: string[];
  currentToken: string;
  isValueContext: boolean; // Whether we're in a value context (after = in --option=<TAB>)
  optionName?: string; // The option name if in value context (e.g., "--scan-level" for "--scan-level=<TAB>")
  optionPrefix?: string; // Prefix for value completion (e.g., "tr" for "--scan-level=tr<TAB>")
}



