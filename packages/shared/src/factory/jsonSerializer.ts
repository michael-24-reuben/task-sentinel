export function stringifyWithInlineNodes(
    value: unknown,
    inlineKeys: readonly string[],
    indent = 2,
): string {
    const inlineKeySet = new Set(inlineKeys);

    return stringifyNode(value, {
        inlineKeySet,
        indent,
        depth: 0,
        forceInline: false,
    });
}

interface StringifyContext {
    inlineKeySet: Set<string>;
    indent: number;
    depth: number;
    forceInline: boolean;
}

function stringifyNode(value: unknown, context: StringifyContext): string {
    if (value === null || typeof value !== 'object') {
        return JSON.stringify(value);
    }

    if (Array.isArray(value)) {
        return stringifyArray(value, context);
    }

    return stringifyObject(value as Record<string, unknown>, context);
}

function stringifyObject(
    value: Record<string, unknown>,
    context: StringifyContext,
): string {
    const entries = Object.entries(value);

    if (entries.length === 0) return '{}';

    if (context.forceInline) {
        return `{ ${entries
            .map(([key, nested]) => {
                return `${JSON.stringify(key)}: ${stringifyNode(nested, {
                    ...context,
                    forceInline: true,
                })}`;
            })
            .join(', ')} }`;
    }

    const currentIndent = ' '.repeat(context.depth * context.indent);
    const nextIndent = ' '.repeat((context.depth + 1) * context.indent);

    return `{\n${entries
        .map(([key, nested]) => {
            const shouldInline = context.inlineKeySet.has(key);

            return `${nextIndent}${JSON.stringify(key)}: ${stringifyNode(nested, {
                ...context,
                depth: context.depth + 1,
                forceInline: shouldInline,
            })}`;
        })
        .join(',\n')}\n${currentIndent}}`;
}

function stringifyArray(value: unknown[], context: StringifyContext): string {
    if (value.length === 0) return '[]';

    if (context.forceInline) {
        return `[${value
            .map((entry) =>
                stringifyNode(entry, {
                    ...context,
                    forceInline: true,
                }),
            )
            .join(', ')}]`;
    }

    const currentIndent = ' '.repeat(context.depth * context.indent);
    const nextIndent = ' '.repeat((context.depth + 1) * context.indent);

    return `[\n${value
        .map((entry) => {
            return `${nextIndent}${stringifyNode(entry, {
                ...context,
                depth: context.depth + 1,
            })}`;
        })
        .join(',\n')}\n${currentIndent}]`;
}