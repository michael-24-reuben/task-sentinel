import {CliArgStream} from "./CliArgStream.js";
import {ArgBlockRule} from "./ArgBlockRule.js";

export class ArgBlacklist<TContext> {
    private readonly rules: ArgBlockRule[] = [];

    remove(ruleToRemove: ArgBlockRule): this {
        const index = this.rules.findIndex((rule) => rule === ruleToRemove);

        if (index >= 0) {
            this.rules.splice(index, 1);
        }

        return this;
    }

    removeAll(rulesToRemove: readonly ArgBlockRule[]): this {
        for (const ruleToRemove of rulesToRemove) {
            this.remove(ruleToRemove);
        }

        return this;
    }

    add(rule: ArgBlockRule): void {
        this.rules.push(rule);
    }

    addAll(rule: ArgBlockRule[]): void {
        this.rules.push(...rule);
    }

    isBlocked(arg: string, stream: CliArgStream<TContext>): boolean {
        return this.rules.some((rule) => {
            if (typeof rule === 'string') {
                return rule === arg;
            }

            return rule(arg, stream);
        });
    }

    contains(arg: string, stream: CliArgStream<TContext>): boolean {
        return this.isBlocked(arg, stream);
    }

    clear(): void {
        this.rules.length = 0;
    }
}