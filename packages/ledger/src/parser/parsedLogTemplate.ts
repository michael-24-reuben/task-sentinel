import {LogFieldTag} from "../types.js";
import {LogTemplateDirective} from "./logTemplateDirective.js";

export interface ParsedLogTemplate {
    directive: LogTemplateDirective;
    tokens: LogTemplateToken[];
}

export type LogTemplateToken =
    | {
    kind: 'text';
    value: string;
}
    | {
    kind: 'field';
    tag: LogFieldTag;
};