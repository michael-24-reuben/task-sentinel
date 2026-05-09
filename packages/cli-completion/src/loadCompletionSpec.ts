/**
 * Load and parse a completion specification JSON file.
 */

import {readFileSync} from 'fs';
import {CompletionSpec} from './types.js';

/**
 * Load a completion spec from a JSON file.
 *
 * @param filePath - Absolute path to the completion JSON file
 * @returns Parsed CompletionSpec
 * @throws Error if file cannot be read or JSON is invalid
 */
export function loadCompletionSpec(filePath: string): CompletionSpec {
    try {
        const content = readFileSync(filePath, 'utf8');
        const spec = JSON.parse(content) as CompletionSpec;
        return spec;
    } catch (error) {
        if (error instanceof SyntaxError) {
            throw new Error(
                `Failed to parse completion spec from ${filePath}: ${error.message}`
            );
        }
        if (error instanceof Error) {
            throw new Error(
                `Failed to load completion spec from ${filePath}: ${error.message}`
            );
        }
        throw error;
    }
}

/**
 * Load a completion spec from a JSON string.
 *
 * @param jsonString - JSON string content
 * @returns Parsed CompletionSpec
 * @throws Error if JSON is invalid
 */
export function parseCompletionSpec(jsonString: string): CompletionSpec {
    try {
        const spec = JSON.parse(jsonString) as CompletionSpec;
        return spec;
    } catch (error) {
        if (error instanceof SyntaxError) {
            throw new Error(`Failed to parse completion spec: ${error.message}`);
        }
        throw error;
    }
}

