import {isForbiddenSelector, PolicyEvaluationLogSelectorRegistry, SelectorValue} from "./PolicyEvaluationLogSelectorRegistry.js";
import {PolicyEvaluationLogTemplateParser} from "./parser/policyEvaluationParser.js";
import type {PolicyEvaluationMode, PolicyEvaluationResult} from "@task-sentinel/policy-engine";
import {LogFieldAttributes, LogFieldFormat, LogFieldTag, LogTemplateRenderContext} from "./types.js";
import {LogTemplateError} from "./error/LogTemplateError.js";
import {ParsedLogTemplate} from "./parser/parsedLogTemplate.js";
import {LogTemplateDirective} from "./parser/logTemplateDirective.js";

export class PolicyEvaluationLogRenderer {
    constructor(
        private readonly selectors = PolicyEvaluationLogSelectorRegistry.default(),
    ) {
    }

    render(
        template: string | ParsedLogTemplate,
        evaluation: PolicyEvaluationResult,
        context: LogTemplateRenderContext = {},
    ): string {
        const parsed =
            typeof template === 'string'
                ? PolicyEvaluationLogTemplateParser.parse(template)
                : template;

        this.assertDirectiveSupportsEvaluation(parsed.directive, evaluation);

        return parsed.tokens
            .map((token) => {
                if (token.kind === 'text') {
                    return token.value;
                }

                return this.renderField(token.tag, evaluation, context);
            })
            .join('');
    }

    private assertDirectiveSupportsEvaluation(
        directive: LogTemplateDirective,
        evaluation: PolicyEvaluationResult,
    ): void {
        if (directive.mode !== evaluation.mode) {
            throw new LogTemplateError(
                `Template mode ${directive.mode} cannot render ${evaluation.mode} evaluation.`,
            );
        }
    }

    private renderField(
        tag: LogFieldTag,
        evaluation: PolicyEvaluationResult,
        context: LogTemplateRenderContext,
    ): string {
        if (!this.shouldRenderForMode(tag, evaluation.mode)) {
            return tag.attributes.empty ?? '';
        }

        const value = this.resolveFieldValue(tag, evaluation);

        if (isEmptyValue(value)) {
            if (tag.attributes.optional) {
                return '';
            }

            return tag.attributes.empty ?? '';
        }

        if (!this.passesEnumRule(value, tag.attributes)) {
            return tag.attributes.empty ?? '';
        }

        return this.applyAffixes(
            this.formatValue(value, tag.attributes, context),
            tag.attributes,
        );
    }

    private shouldRenderForMode(
        tag: LogFieldTag,
        mode: PolicyEvaluationMode,
    ): boolean {
        const modes = tag.attributes.modes;

        if (!modes || modes.length === 0) {
            return true;
        }

        return modes.includes(mode);
    }

    private resolveFieldValue(
        tag: LogFieldTag,
        evaluation: PolicyEvaluationResult,
    ): SelectorValue {
        if (isForbiddenSelector(tag.selector)) {
            throw new LogTemplateError(
                `Selector "${tag.selector}" is blocked from human log templates.`,
            );
        }

        if (tag.selector.startsWith('@')) {
            return readRawPath(evaluation, tag.selector.slice(1));
        }

        return this.selectors.resolve(tag.selector, evaluation);
    }

    private passesEnumRule(
        value: SelectorValue,
        attributes: LogFieldAttributes,
    ): boolean {
        if (!attributes.enum || attributes.enum.length === 0) {
            return true;
        }

        const values = Array.isArray(value) ? value : [value];

        return values.some((entry) => {
            const rendered = String(entry);

            return attributes.enum!.some((allowed) => {
                if (attributes.ignoreCase) {
                    return rendered.toLowerCase() === allowed.toLowerCase();
                }

                return rendered === allowed;
            });
        });
    }

    private formatValue(
        value: SelectorValue,
        attributes: LogFieldAttributes,
        context: LogTemplateRenderContext,
    ): string {
        if (Array.isArray(value)) {
            return this.formatArrayValue(value, attributes, context);
        }

        return this.formatScalarValue(value, attributes, context);
    }

    private formatArrayValue(
        value: SelectorValue[],
        attributes: LogFieldAttributes,
        context: LogTemplateRenderContext,
    ): string {
        const sliced =
            attributes.max === undefined ? value : value.slice(0, attributes.max);

        if (sliced.length === 0) {
            return attributes.empty ?? '';
        }

        if (attributes.each) {
            return sliced
                .map((entry) =>
                    attributes.each!.replace(
                        /\{value}/g,
                        this.formatScalarValue(entry, attributes, context),
                    ),
                )
                .join('\n');
        }

        return sliced
            .map((entry) => this.formatScalarValue(entry, attributes, context))
            .join(attributes.join ?? ', ');
    }

    private formatScalarValue(
        value: SelectorValue,
        attributes: LogFieldAttributes,
        context: LogTemplateRenderContext,
    ): string {
        let rendered: string;

        if (typeof value === 'object' && value !== null) {
            rendered = JSON.stringify(value);
        } else {
            rendered = String(value);
        }

        rendered = applyFormat(rendered, value, attributes.format);

        if (context.escapeRenderedValues ?? true) {
            rendered = escapeRenderedValue(rendered);
        }

        return rendered;
    }

    private applyAffixes(
        value: string,
        attributes: LogFieldAttributes,
    ): string {
        if (value.length === 0) {
            return value;
        }

        return `${attributes.prefix ?? ''}${value}${attributes.suffix ?? ''}`;
    }
}

function readRawPath(source: unknown, path: string): SelectorValue {
    if (isForbiddenSelector(path)) {
        throw new LogTemplateError(
            `Raw selector "${path}" is blocked from human log templates.`,
        );
    }

    if (!path || path.includes('..')) {
        throw new LogTemplateError(`Invalid raw selector path "${path}".`);
    }

    let current: unknown = source;

    for (const part of path.split('.')) {
        if (current === null || current === undefined) {
            return undefined;
        }

        if (Array.isArray(current)) {
            const index = Number(part);

            if (!Number.isInteger(index)) {
                return undefined;
            }

            current = current[index];
            continue;
        }

        if (typeof current !== 'object') {
            return undefined;
        }

        current = (current as Record<string, unknown>)[part];
    }

    return current as SelectorValue;
}

function applyFormat(
    rendered: string,
    original: SelectorValue,
    format?: LogFieldFormat,
): string {
    if (!format) {
        return rendered;
    }

    switch (format) {
        case 'yes-no':
            return original ? 'Yes' : 'No';

        case 'upper':
            return rendered.toUpperCase();

        case 'lower':
            return rendered.toLowerCase();

        case 'json':
            return JSON.stringify(original);

        case 'epoch-time': {
            const epochMs = Number(original);

            if (!Number.isFinite(epochMs)) {
                return rendered;
            }

            return new Date(epochMs).toLocaleTimeString();
        }

        default: {
            if (format.startsWith('fixed:')) {
                const digits = Number(format.slice('fixed:'.length));
                const numeric = Number(original);

                if (!Number.isFinite(numeric)) {
                    return rendered;
                }

                return numeric.toFixed(digits);
            }

            return rendered;
        }
    }
}

function isEmptyValue(value: SelectorValue): boolean {
    if (value === null || value === undefined) {
        return true;
    }

    if (Array.isArray(value)) {
        return value.length === 0;
    }

    if (typeof value === 'string') {
        return value.length === 0;
    }

    return false;
}

function escapeRenderedValue(value: string): string {
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}