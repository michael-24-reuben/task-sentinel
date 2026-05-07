import { ProcessIdentitySnapshot } from "@task-sentinel/shared";
import { normalizeIdentityPart } from "./normalization.js";

export function makeProcessIdentityKey(snapshot: Pick<ProcessIdentitySnapshot, 'executableName' | 'executionPath' | 'commandLine'>): string {
    const path = normalizeIdentityPart(snapshot.executionPath ?? undefined);
    if (path) return `path:${path}`;

    const command = normalizeIdentityPart(snapshot.commandLine ?? undefined);
    const name = normalizeIdentityPart(snapshot.executableName) || 'unknown-process';

    // Command line is useful when path is unavailable, but do not let an empty/null path collapse every process together.
    return command ? `name:${name}|cmd:${command}` : `name:${name}`;
}

