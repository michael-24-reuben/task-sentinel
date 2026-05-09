export class LogTemplateError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'LogTemplateError';
    }
}