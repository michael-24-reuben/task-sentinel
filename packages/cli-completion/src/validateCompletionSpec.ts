/**
 * Validate a completion specification against schema constraints.
 */

import {
  CompletionSpec,
  CompletionCommandSpec,
  CompletionSequenceNode,
  CompletionGroup,
  CompletionChoiceNode,
  CompletionManyNode,
  CompletionOneOrMoreNode,
} from './types.js';

export interface ValidationError {
  path: string;
  message: string;
}

/**
 * Validate a completion spec.
 *
 * @param spec - The spec to validate
 * @returns Array of validation errors, empty if valid
 */
export function validateCompletionSpec(spec: unknown): ValidationError[] {
  const errors: ValidationError[] = [];

  if (!spec || typeof spec !== 'object') {
    errors.push({ path: '$', message: 'Spec must be an object' });
    return errors;
  }

  const typedSpec = spec as Record<string, unknown>;

  // Validate program
  if (!typedSpec.program || typeof typedSpec.program !== 'string') {
    errors.push({ path: '$.program', message: 'Program name is required' });
  }

  // Validate commands
  if (!typedSpec.commands || typeof typedSpec.commands !== 'object') {
    errors.push({
      path: '$.commands',
      message: 'Commands object is required',
    });
    return errors;
  }

  const commands = typedSpec.commands as Record<string, unknown>;
  for (const [cmdName, cmdSpec] of Object.entries(commands)) {
    const cmdErrors = validateCommandSpec(
      cmdName,
      cmdSpec,
      `$.commands.${cmdName}`
    );
    errors.push(...cmdErrors);
  }

  return errors;
}

function validateCommandSpec(
  name: string,
  spec: unknown,
  path: string
): ValidationError[] {
  const errors: ValidationError[] = [];

  if (!spec || typeof spec !== 'object') {
    errors.push({ path, message: `Command "${name}" must be an object` });
    return errors;
  }

  const typedSpec = spec as Record<string, unknown>;

  // Validate usage
  if (!typedSpec.usage || typeof typedSpec.usage !== 'string') {
    errors.push({
      path: `${path}.usage`,
      message: 'Usage is required and must be a string',
    });
  }

  // Validate sequence
  if (!Array.isArray(typedSpec.sequence)) {
    errors.push({
      path: `${path}.sequence`,
      message: 'Sequence must be an array',
    });
  } else {
    const seqErrors = validateSequence(
      typedSpec.sequence,
      `${path}.sequence`
    );
    errors.push(...seqErrors);
  }

  // Validate groups
  if (!typedSpec.groups || typeof typedSpec.groups !== 'object') {
    errors.push({
      path: `${path}.groups`,
      message: 'Groups object is required',
    });
  } else {
    const groups = typedSpec.groups as Record<string, unknown>;
    for (const [groupName, groupSpec] of Object.entries(groups)) {
      const groupErrors = validateGroup(
        groupName,
        groupSpec,
        `${path}.groups.${groupName}`
      );
      errors.push(...groupErrors);
    }
  }

  // Validate valueSets (optional)
  if (typedSpec.valueSets && typeof typedSpec.valueSets !== 'object') {
    errors.push({
      path: `${path}.valueSets`,
      message: 'ValueSets must be an object',
    });
  }

  return errors;
}

function validateSequence(
  sequence: unknown[],
  path: string
): ValidationError[] {
  const errors: ValidationError[] = [];

  sequence.forEach((node, index) => {
    const nodeErrors = validateSequenceNode(node, `${path}[${index}]`);
    errors.push(...nodeErrors);
  });

  return errors;
}

function validateSequenceNode(
  node: unknown,
  path: string
): ValidationError[] {
  const errors: ValidationError[] = [];

  if (!node || typeof node !== 'object') {
    errors.push({ path, message: 'Sequence node must be an object' });
    return errors;
  }

  const typedNode = node as Record<string, unknown>;
  const kind = typedNode.kind as string;

  if (!kind || typeof kind !== 'string') {
    errors.push({
      path: `${path}.kind`,
      message: 'kind is required and must be a string',
    });
    return errors;
  }

  if (!['choice', 'many', 'oneOrMore', 'one'].includes(kind)) {
    errors.push({
      path: `${path}.kind`,
      message: `kind must be one of: choice, many, oneOrMore, one (got "${kind}")`,
    });
  }

  if (!typedNode.accepts) {
    errors.push({
      path: `${path}.accepts`,
      message: 'accepts is required',
    });
  } else if (!Array.isArray(typedNode.accepts)) {
    errors.push({
      path: `${path}.accepts`,
      message: 'accepts must be an array',
    });
  }

  return errors;
}

function validateGroup(
  name: string,
  spec: unknown,
  path: string
): ValidationError[] {
  const errors: ValidationError[] = [];

  if (!spec || typeof spec !== 'object') {
    errors.push({ path, message: `Group "${name}" must be an object` });
    return errors;
  }

  const typedSpec = spec as Record<string, unknown>;

  // Validate type
  const type = typedSpec.type as string;
  if (!type || typeof type !== 'string') {
    errors.push({
      path: `${path}.type`,
      message: 'type is required and must be a string',
    });
  } else if (!['flag', 'option', 'mixed'].includes(type)) {
    errors.push({
      path: `${path}.type`,
      message: `type must be one of: flag, option, mixed (got "${type}")`,
    });
  }

  // Validate items
  if (!Array.isArray(typedSpec.items)) {
    errors.push({
      path: `${path}.items`,
      message: 'items must be an array',
    });
  }

  return errors;
}

/**
 * Throw if validation fails.
 *
 * @param spec - The spec to validate
 * @throws ValidationError if validation fails
 */
export function assertValidCompletionSpec(spec: unknown): asserts spec is CompletionSpec {
  const errors = validateCompletionSpec(spec);
  if (errors.length > 0) {
    const errorMsg = errors.map((e) => `${e.path}: ${e.message}`).join('\n');
    throw new Error(`Invalid completion spec:\n${errorMsg}`);
  }
}


