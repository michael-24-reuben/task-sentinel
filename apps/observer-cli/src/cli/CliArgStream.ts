import {ArgBlacklist} from "./ArgBlacklist.js";

export type ArgHandler<TContext> = (
    arg: string,
    stream: CliArgStream<TContext>,
    context: TContext,
) => void;

export interface ArgMatch<TContext> {
    matches(arg: string, stream: CliArgStream<TContext>): boolean;
    handle(arg: string, stream: CliArgStream<TContext>, context: TContext): void;
}

export class ArgResolution<TContext> implements ArgMatch<TContext> {
    private constructor(
        private readonly matcher: (arg: string, stream: CliArgStream<TContext>) => boolean,
        private readonly handler: ArgHandler<TContext>,
    ) {}

    static any<TContext>(handler: ArgHandler<TContext>): ArgResolution<TContext> {
        return new ArgResolution(() => true, handler);
    }

    static exact<TContext>(
        expectedArg: string,
        handler: ArgHandler<TContext>,
    ): ArgResolution<TContext> {
        return new ArgResolution((arg) => arg === expectedArg, handler);
    }

    static oneOf<TContext>(
        handlers: Record<string, ArgHandler<TContext>>,
    ): ArgResolution<TContext> {
        return new ArgResolution(
            (arg) => Object.hasOwn(handlers, arg),
            (arg, stream, context) => handlers[arg]?.(arg, stream, context),
        );
    }

    matches(arg: string, stream: CliArgStream<TContext>): boolean {
        return this.matcher(arg, stream);
    }

    handle(arg: string, stream: CliArgStream<TContext>, context: TContext): void {
        this.handler(arg, stream, context);
    }
}

export class CliArgStream<TContext> {
    readonly blacklist = new ArgBlacklist<TContext>();

    private closed: boolean = false;
    private cursor = 0;

    constructor(
        private readonly args: readonly string[],
        private readonly context: TContext,
    ) {}

    get index(): number {
        return this.cursor;
    }

    get current(): string | undefined {
        return this.args[this.cursor];
    }

    get previous(): string | undefined {
        return this.args[this.cursor - 1];
    }

    get done(): boolean {
        if (this.closed) {
            return true;
        }
        return this.cursor >= this.args.length;
    }

    get resolved(): readonly string[] {
        return this.args.slice(0, this.cursor);
    }

    get unresolved(): readonly string[] {
        return this.args.slice(this.cursor);
    }

    get upcoming(): readonly string[] {
        return this.args.slice(this.cursor + 1);
    }

    get isClosed(): boolean {
        return this.closed;
    }

    peek(offset = 0): string | undefined {
        return this.args[this.cursor + offset];
    }

    advance(count = 1): this {
        this.cursor += count;
        return this;
    }

    consumeCurrent(): this {
        this.advance();
        return this;
    }

    handleCurrent(resolution: ArgMatch<TContext>): this {
        if (this.closed) {
            return this;
        }

        const arg = this.current;

        if (arg === undefined) {
            return this;
        }

        if (this.blacklist.isBlocked(arg, this)) {
            return this;
        }

        if (resolution.matches(arg, this)) {
            resolution.handle(arg, this, this.context);
        }

        return this;
    }

    next(resolution: ArgMatch<TContext>): this {
        if (this.closed) {
            return this;
        }

        this.handleCurrent(resolution);
        this.advance();

        return this;
    }

    nextValueOf(key: string, resolution: ArgMatch<TContext>,): this {
        if (this.closed) {
            return this;
        }

        const current = this.current;
        const value = this.peek(1);

        if (current !== key || value === undefined) {
            this.advance();
            return this;
        }

        if (resolution.matches(value, this)) {
            this.advance();
            resolution.handle(value, this, this.context);
        }

        this.advance();
        return this;
    }

    consumeAll(resolver: ArgMatch<TContext>): TContext {
        while (!this.done) {
            this.next(resolver);
        }

        return this.context;
    }

    close() {
        this.closed = true;
        return this;
    }
}