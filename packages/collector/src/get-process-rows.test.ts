import {execFile} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from "node:util";
import {mapRawProcessToActiveSnapshot} from "./mappers/mapRawProcess.js";
import {mapWindowsProcessRow} from "./adapters/windows/mapWindowsProcessRow.js";
import {WindowsProcessRow} from "./adapters/windows/types/WindowsProcessRow.js";

const adapterDir = path.dirname(fileURLToPath(import.meta.url));
const scriptPath = path.join(adapterDir, '../src/adapters/windows/scripts', 'Get-ProcessRows.ps1',);

const execFileAsync = promisify(execFile);

function toArray<T>(value: T | T[] | null | undefined): T[] {
    if (!value) return [];
    return Array.isArray(value) ? value : [value];
}

async function invokeGetProcessRows(args: string[]) {
    try {
        const {stdout, stderr} = await execFileAsync('powershell.exe', args, {
            windowsHide: true,
            maxBuffer: 1024 * 1024 * 16,
            encoding: 'utf8',
            // cwd: repoRoot,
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

function getScriptArgsAll(options: { requireAdmin?: boolean; enableLogging?: boolean; } = {}): string[] {
    return [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,

        `--require-admin=${options.requireAdmin === true ? 'true' : 'false'}`,
        `--enable-logging=${options.enableLogging === true ? 'true' : 'false'}`,

        '--include-security=true',
        '--needs-cim=true',
        '--include-all',
    ];
}

function parseRequireAdminArg(): boolean {
    const arg = process.argv.find((value) => value.startsWith('--require-admin='));
    return arg ? arg.slice('--require-admin='.length) === 'true' : true;
}

const requireAdmin = parseRequireAdminArg();
const args = getScriptArgsAll({requireAdmin});

const stdout = await invokeGetProcessRows(args);
const rows = toArray(JSON.parse(stdout || '[]') as WindowsProcessRow | WindowsProcessRow[]);
const mapped = rows.map((row) => mapWindowsProcessRow(row));
const snapshots = mapped.map((row) => mapRawProcessToActiveSnapshot(row, 0));

const rawWithSha256 = rows.filter((row) => row.SHA256);
const mappedWithSha256 = mapped.filter((row) => row.trust?.sha256);
const snapshotsWithSha256 = snapshots.filter((row) => row.trust?.file?.sha256);

if (rawWithSha256.length !== mappedWithSha256.length) {
    throw new Error(
        `Raw SHA256 count (${rawWithSha256.length}) does not match mapped trust.sha256 count (${mappedWithSha256.length}).`,
    );
}

if (mappedWithSha256.length !== snapshotsWithSha256.length) {
    throw new Error(
        `Mapped trust.sha256 count (${mappedWithSha256.length}) does not match snapshot trust.file.sha256 count (${snapshotsWithSha256.length}).`,
    );
}

const rawSample = rawWithSha256[0];
const mappedSample = mappedWithSha256[0];
const snapshotSample = snapshotsWithSha256[0];

console.log(JSON.stringify({
    requireAdmin,
    totals: {
        rawRows: rows.length,
        rawWithExecutionPath: rows.filter((row) => row.ExecutablePath).length,
        rawWithSha256: rawWithSha256.length,
        mappedWithTrustSha256: mappedWithSha256.length,
        snapshotsWithTrustFileSha256: snapshotsWithSha256.length,
    },
    samples: {
        raw: rawSample
            ? {
                ProcessId: rawSample.ProcessId,
                Name: rawSample.Name,
                ExecutablePath: rawSample.ExecutablePath,
                SHA256: rawSample.SHA256,
                SignaturePublisher: rawSample.SignaturePublisher,
                HasValidSignature: rawSample.HasValidSignature,
            }
            : null,
        mapped: mappedSample
            ? {
                pid: mappedSample.pid,
                executableName: mappedSample.executableName,
                executionPath: mappedSample.executionPath,
                trust: mappedSample.trust,
            }
            : null,
        snapshot: snapshotSample
            ? {
                pid: snapshotSample.identity.pid,
                executableName: snapshotSample.identity.executableName,
                executionPath: snapshotSample.identity.executionPath,
                trust: snapshotSample.trust,
            }
            : null,
    },
}, null, 2));
