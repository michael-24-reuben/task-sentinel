import type {PolicyEvaluationMode} from "@task-sentinel/policy-engine";
import {LogTemplateError} from "../error/LogTemplateError.js";
import {LogFieldAttributes, LogFieldFormat} from "../types.js";
import {LogTemplateDirective} from "./logTemplateDirective.js";
import {LogTemplateToken, ParsedLogTemplate} from "./parsedLogTemplate.js";

function isPolicyEvaluationMode(value: string | undefined,): value is PolicyEvaluationMode {
    return (
        value === 'LIGHT' ||
        value === 'STANDARD' ||
        value === 'SURVEILLANCE' ||
        value === 'FULL'
    );
}

function splitPipeList(value: string): string[] {
    return value
        .split('|')
        .map((entry) => entry.trim())
        .filter(Boolean);
}

function parseModeList(value: string): PolicyEvaluationMode[] {
    return splitPipeList(value).map((mode) => {
        const normalized = mode.toUpperCase();

        if (!isPolicyEvaluationMode(normalized)) {
            throw new LogTemplateError(`Invalid mode "${mode}".`);
        }

        return normalized;
    });
}

function parseBooleanAttribute(value: string, name: string): boolean {
    if (value === 'true') return true;
    if (value === 'false') return false;

    throw new LogTemplateError(
        `Attribute "${name}" expects "true" or "false".`,
    );
}

function parsePositiveInteger(value: string, name: string): number {
    const parsed = Number(value);

    if (!Number.isInteger(parsed) || parsed < 0) {
        throw new LogTemplateError(
            `Attribute "${name}" expects a positive integer.`,
        );
    }

    return parsed;
}

function parseFieldFormat(value: string): LogFieldFormat {
    if (
        value === 'yes-no' ||
        value === 'upper' ||
        value === 'lower' ||
        value === 'json' ||
        value === 'epoch-time'
    ) {
        return value;
    }

    const fixedMatch = value.match(/^fixed:(\d+)$/);

    if (fixedMatch) {
        return `fixed:${Number(fixedMatch[1])}` as LogFieldFormat;
    }

    throw new LogTemplateError(`Unknown format "${value}".`);
}

function decodeTemplateEntities(value: string): string {
    return value
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&');
}


export class LogTemplateDirectiveParser {
    private static readonly directivePattern = /^#task-sentinel\/log-template\s+(.+)$/;

    static parse(line: string): LogTemplateDirective {
        const match = line.match(this.directivePattern);

        if (!match) {
            throw new LogTemplateError(
                'Missing directive header. Expected: #task-sentinel/log-template mode=LIGHT format=human version=1',
            );
        }

        const attrs = this.parseAttributes(match[1]);

        const mode = attrs.get('mode')?.toUpperCase();
        const format = attrs.get('format');
        const version = Number(attrs.get('version'));

        if (!isPolicyEvaluationMode(mode)) {
            throw new LogTemplateError(
                `Invalid log template mode: ${mode ?? '(missing)'}`,
            );
        }

        if (format !== 'human') {
            throw new LogTemplateError(
                `Invalid log template format: ${format ?? '(missing)'}`,
            );
        }

        if (!Number.isInteger(version) || version < 1) {
            throw new LogTemplateError(
                `Invalid log template version: ${attrs.get('version') ?? '(missing)'}`,
            );
        }

        return {
            name: 'task-sentinel/log-template',
            mode,
            format,
            version,
        };
    }

    private static parseAttributes(source: string): Map<string, string> {
        const attrs = new Map<string, string>();

        for (const part of source.trim().split(/\s+/)) {
            const [key, ...rest] = part.split('=');

            if (!key || rest.length === 0) {
                continue;
            }

            attrs.set(key, rest.join('=').replace(/^"|"$/g, ''));
        }

        return attrs;
    }
}

export class LogTemplateBodyParser {
    private static readonly tagPattern =
        /<([@A-Za-z_][@A-Za-z0-9_.-]*)([^<>]*)>/g;

    static parse(body: string): LogTemplateToken[] {
        const tokens: LogTemplateToken[] = [];
        let cursor = 0;

        for (const match of body.matchAll(this.tagPattern)) {
            const index = match.index ?? 0;

            if (index > cursor) {
                tokens.push({
                    kind: 'text',
                    value: decodeTemplateEntities(body.slice(cursor, index)),
                });
            }

            tokens.push({
                kind: 'field',
                tag: {
                    selector: match[1],
                    attributes: LogFieldAttributeParser.parse(match[2] ?? ''),
                    raw: match[0],
                },
            });

            cursor = index + match[0].length;
        }

        if (cursor < body.length) {
            tokens.push({
                kind: 'text',
                value: decodeTemplateEntities(body.slice(cursor)),
            });
        }

        return tokens;
    }
}

export class LogFieldAttributeParser {
    private static readonly attributePattern =
        /([A-Za-z][A-Za-z0-9-]*)="([^"]*)"/g;

    static parse(source: string): LogFieldAttributes {
        const attributes: LogFieldAttributes = {};

        for (const match of source.matchAll(this.attributePattern)) {
            const name = match[1];
            const value = decodeTemplateEntities(match[2]);

            switch (name) {
                case 'optional':
                    attributes.optional = parseBooleanAttribute(value, name);
                    break;

                case 'modes':
                    attributes.modes = parseModeList(value);
                    break;

                case 'enum':
                    attributes.enum = splitPipeList(value);
                    break;

                case 'ignore-case':
                    attributes.ignoreCase = parseBooleanAttribute(value, name);
                    break;

                case 'join':
                    attributes.join = value;
                    break;

                case 'empty':
                    attributes.empty = value;
                    break;

                case 'prefix':
                    attributes.prefix = value;
                    break;

                case 'suffix':
                    attributes.suffix = value;
                    break;

                case 'format':
                    attributes.format = parseFieldFormat(value);
                    break;

                case 'each':
                    attributes.each = value;
                    break;

                case 'max':
                    attributes.max = parsePositiveInteger(value, name);
                    break;

                default:
                    throw new LogTemplateError(
                        `Unknown field attribute "${name}".`,
                    );
            }
        }

        return attributes;
    }
}


export class PolicyEvaluationLogTemplateParser {
    static parse(template: string): ParsedLogTemplate {
        const normalized = template.replace(/\r\n/g, '\n');
        const [firstLine = '', ...bodyLines] = normalized.split('\n');

        const directive = LogTemplateDirectiveParser.parse(firstLine);
        const body = bodyLines.join('\n');

        return {
            directive,
            tokens: LogTemplateBodyParser.parse(body),
        };
    }
}
