import {readFile} from 'node:fs/promises';
import {PolicyEvaluationLogTemplateParser} from "./parser/policyEvaluationParser.js";
import {ParsedLogTemplate} from "./parser/parsedLogTemplate.js";

export class PolicyEvaluationLogTemplateFile {
    static async load(filePath: string): Promise<ParsedLogTemplate> {
        const template = await readFile(filePath, 'utf8');
        return PolicyEvaluationLogTemplateParser.parse(template);
    }
}


