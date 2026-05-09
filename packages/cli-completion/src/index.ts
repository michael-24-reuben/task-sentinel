/**
 * CLI Completion Engine for Task Sentinel
 *
 * Provides a reusable completion system for shell integration.
 *
 * @packageDocumentation
 */

// Core types
export type {
  CompletionSpec,
  CompletionCommandSpec,
  CompletionSequenceNode,
  CompletionChoiceNode,
  CompletionManyNode,
  CompletionOneOrMoreNode,
  CompletionInlineGroup,
  CompletionGroup,
  CompletionItem,
  CompletionValueSpec,
  CompletionSuggestion,
  TokenAnalysis,
} from './types.js';

// Loading
export { loadCompletionSpec, parseCompletionSpec } from './loadCompletionSpec.js';

// Validation
export {
  validateCompletionSpec,
  assertValidCompletionSpec,
  type ValidationError,
} from './validateCompletionSpec.js';

// Token analysis
export {
  normalizeTokens,
  analyzeTokens,
  parseOptionToken,
  unquoteToken,
} from './normalizeTokens.js';

// Suggestion engine
export {
  CompletionEngine,
  suggestCompletions,
} from './suggestCompletions.js';

// Rendering
export {
  renderPowerShellCompletion,
  generatePowerShellProfileSnippet,
  getPowerShellSetupHelp,
} from './render/renderPowerShellCompletion.js';

