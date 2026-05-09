import type {PolicyEvaluationMode} from "@task-sentinel/policy-engine";

type LogTemplateFormat = 'human';

export interface LogTemplateDirective {
    name: 'task-sentinel/log-template';
    mode: PolicyEvaluationMode;
    format: LogTemplateFormat;
    version: number;
}