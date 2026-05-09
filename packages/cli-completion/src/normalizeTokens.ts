/**
 * Normalize and analyze command tokens for completion context.
 */

import { TokenAnalysis } from './types.js';

/**
 * Normalize a command line string into tokens.
 *
 * Handles:
 * - Quoted strings
 * - Options with = (--option=value)
 * - Options with spaces (--option value)
 * - Flags (-f, --flag)
 *
 * @param commandLine - The command line string
 * @returns Array of tokens
 */
export function normalizeTokens(commandLine: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inQuotes = false;
  let quoteChar = '';

  for (let i = 0; i < commandLine.length; i++) {
    const char = commandLine[i];

    if ((char === '"' || char === "'") && (i === 0 || commandLine[i - 1] !== '\\')) {
      if (!inQuotes) {
        inQuotes = true;
        quoteChar = char;
      } else if (char === quoteChar) {
        inQuotes = false;
      }
      current += char;
    } else if (char === ' ' && !inQuotes) {
      if (current) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += char;
    }
  }

  if (current) {
    tokens.push(current);
  }

  return tokens;
}

/**
 * Analyze tokens from the current command line.
 *
 * Determines context such as:
 * - Whether we're completing a command name
 * - Whether we're completing option names
 * - Whether we're completing option values
 *
 * @param commandLine - The full command line string
 * @param cursorPosition - Cursor position in the command line (defaults to end)
 * @returns TokenAnalysis with context information
 */
export function analyzeTokens(
  commandLine: string,
  cursorPosition?: number
): TokenAnalysis {
  const position = cursorPosition ?? commandLine.length;
  const beforeCursor = commandLine.substring(0, position);
  const tokens = normalizeTokens(beforeCursor);

  // Determine the current token being typed
  // If the line ends with whitespace, currentToken is empty (we're starting a new token)
  let currentToken = '';

  if (beforeCursor.length > 0 && !beforeCursor.endsWith(' ') && !beforeCursor.endsWith('\t')) {
    // User is typing a token
    currentToken = tokens[tokens.length - 1] ?? '';
  }

  // Check if we're in a value context (--option=<value>)
  const isValueContext = currentToken.includes('=');
  let optionName: string | undefined;
  let optionPrefix: string | undefined;

  if (isValueContext) {
    const [name, value] = currentToken.split('=', 2);
    optionName = name;
    optionPrefix = value ?? '';
  }

  return {
    tokens,
    currentToken,
    isValueContext,
    optionName,
    optionPrefix,
  };
}

/**
 * Parse an option flag to get its name and value part.
 *
 * Examples:
 * - "--interval" -> { name: "--interval", value: undefined }
 * - "--interval=5000" -> { name: "--interval", value: "5000" }
 * - "--profile=FULL" -> { name: "--profile", value: "FULL" }
 *
 * @param token - The token to parse
 * @returns Object with name and optional value
 */
export function parseOptionToken(
  token: string
): { name: string; value?: string } {
  if (!token.startsWith('-')) {
    return { name: token };
  }

  if (token.includes('=')) {
    const [name, value] = token.split('=', 2);
    return { name, value };
  }

  return { name: token };
}

/**
 * Normalize a token by removing quotes if present.
 *
 * @param token - The token to normalize
 * @returns Token with quotes removed
 */
export function unquoteToken(token: string): string {
  if ((token.startsWith('"') && token.endsWith('"')) ||
      (token.startsWith("'") && token.endsWith("'"))) {
    return token.slice(1, -1);
  }
  return token;
}


