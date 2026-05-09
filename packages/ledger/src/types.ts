import type {PolicyEvaluationMode} from "@task-sentinel/policy-engine";

export interface LogTemplateRenderContext {
    now?: Date;
    escapeRenderedValues?: boolean;
}

export interface LogFieldTag {
    selector: string;
    attributes: LogFieldAttributes;
    raw: string;
}

export interface LogFieldAttributes {
    optional?: boolean;
    modes?: PolicyEvaluationMode[];
    enum?: string[];
    ignoreCase?: boolean;
    join?: string;
    empty?: string;
    prefix?: string;
    suffix?: string;
    format?: LogFieldFormat;
    each?: string;
    max?: number;
}

export type LogFieldFormat =
    | 'yes-no'
    | 'upper'
    | 'lower'
    | 'json'
    | 'epoch-time'
    | `fixed:${number}`;