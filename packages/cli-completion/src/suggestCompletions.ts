/**
 * Core completion suggestion engine.
 *
 * Generates shell completion suggestions based on a completion spec and current tokens.
 */

import {
  CompletionSpec,
  CompletionCommandSpec,
  CompletionGroup,
  CompletionItem,
  CompletionSuggestion,
  CompletionChoiceNode,
  CompletionOneNode,
  CompletionManyNode,
  CompletionOneOrMoreNode,
  CompletionInlineGroup,
} from './types.js';
import { analyzeTokens, parseOptionToken } from './normalizeTokens.js';

/**
 * Main completion suggestion engine.
 */
export class CompletionEngine {
  private spec: CompletionSpec;

  constructor(spec: CompletionSpec) {
    this.spec = spec;
  }

  /**
   * Get completion suggestions for a given command line.
   *
   * @param commandLine - The full command line string (e.g., "task-sentinel observe --scan")
   * @param cursorPosition - Optional cursor position (defaults to end of line)
   * @returns Array of completion suggestions
   */
  suggest(commandLine: string, cursorPosition?: number): CompletionSuggestion[] {
    const analysis = analyzeTokens(commandLine, cursorPosition);

    // Filter out program name from tokens
    const relevantTokens = analysis.tokens.slice(
      analysis.tokens[0] === this.spec.program ? 1 : 0
    );

    if (!relevantTokens.length) {
      // No command yet - suggest commands
      return this.suggestCommands();
    }

    const commandName = relevantTokens[0];
    const commandSpec = this.spec.commands[commandName];

    if (!commandSpec) {
      // Unknown command - suggest known commands
      return this.suggestCommands();
    }

    if (analysis.isValueContext && analysis.optionName) {
      // We're completing a value for an option
      return this.suggestValues(
        commandSpec,
        analysis.optionName,
        analysis.optionPrefix ?? ''
      );
    }

    // We're completing option/flag names or next sequence item
    const remainingTokens = relevantTokens.slice(1);
    return this.suggestNextItems(commandSpec, remainingTokens, analysis.currentToken);
  }

  /**
   * Suggest command names.
   */
  private suggestCommands(): CompletionSuggestion[] {
    return Object.keys(this.spec.commands).map((name) => ({
      label: name,
      description: 'Command',
      type: 'command',
    }));
  }

  /**
   * Suggest values for an option.
   */
  private suggestValues(
    commandSpec: CompletionCommandSpec,
    optionName: string,
    prefix: string
  ): CompletionSuggestion[] {
    // Find the item by name (handles nested groups)
    const item = this.findAllItems(commandSpec, optionName);

    if (item) {
      if (item.enums) {
        const suggestions = item.enums.map((e) => {
          const value = typeof e === 'string' ? e : e.value;
          const description = typeof e === 'string' ? undefined : e.description;
          return {
            label: value,
            description,
            type: 'value' as const,
            value,
          };
        });

        // Filter by prefix if provided
        if (prefix) {
          return suggestions.filter((s) =>
            s.label.toLowerCase().startsWith(prefix.toLowerCase())
          );
        }

        return suggestions;
      }

      // Also check valueSets
      if (item.value?.source) {
        const valueSet = commandSpec.valueSets?.[item.value.source];
        if (valueSet) {
          const suggestions = valueSet.map((value) => ({
            label: value,
            type: 'value' as const,
            value,
          }));

          // Filter by prefix if provided
          if (prefix) {
            return suggestions.filter((s) =>
              s.label.toLowerCase().startsWith(prefix.toLowerCase())
            );
          }

          return suggestions;
        }
      }
    }

    return [];
  }

  /**
   * Suggest the next items in the sequence (flags, options, next sequence items).
   */
  private suggestNextItems(
    commandSpec: CompletionCommandSpec,
    consumedTokens: string[],
    currentToken: string
  ): CompletionSuggestion[] {
    const suggestions: CompletionSuggestion[] = [];

    // Get items that should be available at current position
    const availableItems = this.getAvailableItems(
      commandSpec,
      consumedTokens,
      currentToken
    );

    // Add all items from available groups
    for (const groupName of availableItems) {
      const items = this.getItemsFromGroup(commandSpec.groups, groupName);

      for (const item of items) {
        // Filter by current token if provided
        if (currentToken && !item.name.startsWith(currentToken)) {
          continue;
        }

        const group = this.findGroupByName(commandSpec.groups, groupName);
        const type = group?.type ?? 'option';

        suggestions.push({
          label: item.name,
          description: item.description ?? undefined,
          type: type === 'flag' ? 'flag' : 'option',
          value: item.name,
        });
      }
    }

    // Remove duplicates
    const seen = new Set<string>();
    return suggestions.filter((s) => {
      if (seen.has(s.label)) return false;
      seen.add(s.label);
      return true;
    });
  }

  /**
   * Get items from a group, handling nested groups.
   */
  private getItemsFromGroup(
    groups: Record<string, unknown>,
    groupName: string
  ): CompletionItem[] {
    const group = groups[groupName];
    if (group && typeof group === 'object') {
      const typedGroup = group as Record<string, unknown>;

      // Check if this is a CompletionGroup with items at top level
      if (Array.isArray(typedGroup.items)) {
        return typedGroup.items as CompletionItem[];
      }
    }

    // If not found as top-level, search for it as a nested group
    for (const [parentName, parentGroup] of Object.entries(groups)) {
      if (!parentGroup || typeof parentGroup !== 'object') continue;
      const typedParent = parentGroup as Record<string, unknown>;

      // Check if this parent has a nested group with the target name
      const nested = typedParent[groupName];
      if (nested && typeof nested === 'object') {
        const typedNested = nested as Record<string, unknown>;
        if (Array.isArray(typedNested.items)) {
          return typedNested.items as CompletionItem[];
        }
      }
    }

    return [];
  }

  /**
   * Find a group by name, handling nested groups.
   */
  private findGroupByName(
    groups: Record<string, unknown>,
    groupName: string
  ): CompletionGroup | undefined {
    const group = groups[groupName];
    if (!group || typeof group !== 'object') {
      return undefined;
    }

    const typedGroup = group as Record<string, unknown>;

    // If it's a group with type property, return it
    if (typedGroup.type === 'flag' || typedGroup.type === 'option' || typedGroup.type === 'mixed') {
      return typedGroup as CompletionGroup;
    }

    // Check if this is a nested group (e.g., "profile" or "options" inside "field")
    for (const parentGroup of Object.values(groups)) {
      if (!parentGroup || typeof parentGroup !== 'object') continue;
      const typedParent = parentGroup as Record<string, unknown>;

      const nested = typedParent[groupName];
      if (nested && typeof nested === 'object') {
        const typedNested = nested as Record<string, unknown>;
        if (typedNested.type === 'flag' || typedNested.type === 'option' || typedNested.type === 'mixed') {
          return typedNested as CompletionGroup;
        }
      }
    }

    return undefined;
  }

  /**
   * Determine which groups should be suggested at the current position in the sequence.
   */
  private getAvailableItems(
    commandSpec: CompletionCommandSpec,
    consumedTokens: string[],
    currentToken: string
  ): string[] {
    const available: string[] = [];

    // For each sequence node, determine if we should suggest from it
    for (let i = 0; i < commandSpec.sequence.length; i++) {
      const seqNode = commandSpec.sequence[i];

      // Check if we should suggest from this sequence position
      if (this.shouldSuggestFromSequence(
        seqNode,
        i,
        consumedTokens,
        commandSpec,
        currentToken
      )) {
        const groupNames = this.getGroupNamesFromNode(seqNode);
        available.push(...groupNames);
      }
    }

    return available;
  }

  /**
   * Extract group names from a sequence node.
   */
  private getGroupNamesFromNode(
    node:
      | CompletionChoiceNode
      | CompletionOneNode
      | CompletionManyNode
      | CompletionOneOrMoreNode
  ): string[] {
    const names: string[] = [];

    for (const accepts of node.accepts) {
      if (typeof accepts === 'string') {
        names.push(accepts);
      } else if (accepts.kind === 'group') {
        names.push(...accepts.accepts);
      }
    }

    return names;
  }

  /**
   * Determine if we should suggest from a particular sequence node.
   */
  private shouldSuggestFromSequence(
    seqNode:
      | CompletionChoiceNode
      | CompletionOneNode
      | CompletionManyNode
      | CompletionOneOrMoreNode,
    nodeIndex: number,
    consumedTokens: string[],
    commandSpec: CompletionCommandSpec,
    currentToken: string
  ): boolean {
    // For 'many' and 'oneOrMore' nodes, always suggest (they're repeatable)
    if (seqNode.kind === 'many' || seqNode.kind === 'oneOrMore') {
      return true;
    }

    // For 'choice' and 'one' nodes, check if we've already consumed an item from this choice
    if (seqNode.kind === 'choice' || seqNode.kind === 'one') {
      // Get all group names that this node accepts
      const groupNames = this.getGroupNamesFromNode(seqNode);

      // Check if any of these groups have already been used
      const alreadyUsed = this.hasUsedAnyGroup(
        groupNames,
        consumedTokens,
        commandSpec
      );

      // If not yet used, suggest from this group
      if (!alreadyUsed) {
        return true;
      }

      // If already used and not required, don't suggest further
      if (alreadyUsed && !seqNode.required) {
        return false;
      }
    }

    return false;
  }

  /**
   * Check if any of the specified groups have been used in the consumed tokens.
   */
  private hasUsedAnyGroup(
    groupNames: string[],
    consumedTokens: string[],
    commandSpec: CompletionCommandSpec
  ): boolean {
    for (const groupName of groupNames) {
      const group = commandSpec.groups[groupName];
      if (!group) continue;

      for (const item of group.items) {
        const optParsed = parseOptionToken(item.name);
        for (const token of consumedTokens) {
          const tokenParsed = parseOptionToken(token);
          if (optParsed.name === tokenParsed.name) {
            return true;
          }
        }
      }
    }

    return false;
  }

  /**
   * Find a completion item by name within a group.
   */
  private findItemByName(
    group: CompletionGroup | Record<string, unknown>,
    name: string
  ): CompletionItem | undefined {
    if (!('items' in group) || !Array.isArray(group.items)) {
      return undefined;
    }

    return (group.items as CompletionItem[]).find((item) => item.name === name);
  }

  /**
   * Find all items in a group or nested groups that match the option name.
   */
  private findAllItems(
    commandSpec: CompletionCommandSpec,
    optionName: string
  ): CompletionItem | undefined {
    // Search all groups and nested groups
    for (const group of Object.values(commandSpec.groups)) {
      if (!group || typeof group !== 'object') continue;

      const typedGroup = group as Record<string, unknown>;

      // Check items in this group
      if (Array.isArray(typedGroup.items)) {
        const item = (typedGroup.items as CompletionItem[]).find(
          (i) => i.name === optionName
        );
        if (item) return item;
      }

      // Check nested groups (like observer-cli structure)
      for (const nested of Object.values(typedGroup)) {
        if (!nested || typeof nested !== 'object') continue;
        const typedNested = nested as Record<string, unknown>;
        if (Array.isArray(typedNested.items)) {
          const item = (typedNested.items as CompletionItem[]).find(
            (i) => i.name === optionName
          );
          if (item) return item;
        }
      }
    }

    return undefined;
  }
}

/**
 * Helper function to create a completion engine and get suggestions.
 *
 * @param spec - The completion specification
 * @param commandLine - The command line to complete
 * @param cursorPosition - Optional cursor position
 * @returns Array of completion suggestions
 */
export function suggestCompletions(
  spec: CompletionSpec,
  commandLine: string,
  cursorPosition?: number
): CompletionSuggestion[] {
  const engine = new CompletionEngine(spec);
  return engine.suggest(commandLine, cursorPosition);
}












