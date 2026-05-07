import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import type {ProcessAdapter, ProcessCollectionProfile, ScriptSection} from '../../types.js';
import {FULL_AUDIT, FULL_PROFILE, ScriptApproval} from "../constants.js";
import {RawProcess} from "../RawProcess.js";
import {mapWindowsProcessRow} from "./mapWindowsProcessRow.js";
import {ProcessCollectionProfileField, profileFieldEntries} from "../../enums/constants.js";
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {WindowsProcessRow} from "./types/WindowsProcessRow.js";

const adapterDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.join(adapterDir, '../../../../../../',);
const scriptPath = path.join(adapterDir, '../../../src/adapters/windows/scripts', 'Get-ProcessRows.ps1',);

const execFileAsync = promisify(execFile);

function toArray<T>(value: T | T[] | null | undefined): T[] {
    if (!value) return [];
    return Array.isArray(value) ? value : [value];
}

function getNeedsFallback(field: ProcessCollectionProfileField, shouldFetch: ScriptApproval, profile: ProcessCollectionProfile,): boolean {
    switch (field) {
        case 'needsCim':
            return (
                shouldFetch('cim') &&
                Boolean(
                    profile.includeCommandLine ||
                    profile.includeUser ||
                    profile.includeParentPid ||
                    profile.includeExecutionPath
                )
            );

        case 'needsOwner':
            return shouldFetch('owner') && Boolean(profile.includeUser);

        case 'needsDisk':
            return shouldFetch('disk') && Boolean(profile.includeDisk);

        case 'needsNetwork':
            return shouldFetch('network') && Boolean(profile.includeNetwork);

        case 'needsGpu':
            return shouldFetch('gpu') && Boolean(profile.includeGpu);

        case 'needsMetadataPublisher':
            return (
                shouldFetch('metadata-publisher') &&
                Boolean(profile.includeMetadataPublisher && profile.includeExecutionPath)
            );

        default:
            return false;
    }
}

async function invokeGetProcessRows(args: string[]) {
    try {
        const {stdout, stderr} = await execFileAsync('powershell.exe', args, {
            windowsHide: true,
            maxBuffer: 1024 * 1024 * 16,
            encoding: 'utf8',
            cwd: repoRoot,
        });

        if (stderr.trim()) {
            console.warn('[powershell stderr]', stderr);
        }

        return stdout;
    } catch (error: any) {
        console.error('[powershell failed]', {
            code: error.code,
            message: error.message,
            stdout: error.stdout,
            stderr: error.stderr,
        });
        throw error;
    }
}

export class WindowsProcessAdapter implements ProcessAdapter {
    async listProcesses(approval: ScriptSection[] = FULL_AUDIT, profile: ProcessCollectionProfile = FULL_PROFILE): Promise<RawProcess[]> {
        const args = this.getScriptArgs(
            (section) => approval.includes(section),
            profile,
        );

        const stdout = await invokeGetProcessRows(args);

        const rows = toArray(JSON.parse(stdout || '[]') as WindowsProcessRow | WindowsProcessRow[]);

        if (rows.length > 0) {
            const firstTen = rows.slice(0, 10).map(r => ({
                name: r.Name,
                processId: r.ProcessId,
            }));
            // Log at most once per batch to avoid spam
            if (Math.random() < 0.1) {
                console.log('[DEBUG] Raw adapter rows (sample):', firstTen);
            }
        }

        return rows
            .filter((row) => Number.isFinite(Number(row.ProcessId)) && typeof row.Name === 'string')
            .map((row) => mapWindowsProcessRow(row));
    }

    private getScriptArgs(shouldFetch: ScriptApproval, profile: ProcessCollectionProfile, options: { requireAdmin?: boolean; enableLogging?: boolean; } = {}): string[] {
        const args: string[] = [];

        const bool = (value: unknown) => (value ? 'true' : 'false');

        for (const [field, alias, value] of profileFieldEntries(profile)) {
            if (field.startsWith('include')) {
                args.push(`--${alias}=${bool(value)}`);

            } else if (field.startsWith('needs')) {
                const fallback = getNeedsFallback(field, shouldFetch, profile);
                const needsValue = profile[field] ?? fallback;

                args.push(`--${alias}=${bool(needsValue)}`);
            }
        }

        const needsCim = profile.needsCim ?? (
            shouldFetch('cim') &&
            Boolean(
                profile.includeCommandLine ||
                profile.includeUser ||
                profile.includeParentPid ||
                profile.includeExecutionPath,
            )
        );

        args.push(`--needs-cim=${bool(needsCim)}`);

        return [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            scriptPath,

            `--require-admin=${options.requireAdmin === true ? 'true' : 'false'}`,
            `--enable-logging=${options.enableLogging === true ? 'true' : 'false'}`,

            ...args,
        ];
    }
}
