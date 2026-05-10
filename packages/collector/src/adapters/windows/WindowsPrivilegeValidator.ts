import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {OSPrivilegeStatus, OSPrivilegeValidator} from "../osValidator.js";

const execFileAsync = promisify(execFile);

export interface WindowsPrivilegeStatus extends OSPrivilegeStatus {
    isWindows: boolean;
}

export class WindowsPrivilegeValidator implements OSPrivilegeValidator<WindowsPrivilegeStatus> {
    async validate(): Promise<WindowsPrivilegeStatus> {
        const isWindows = process.platform === 'win32';

        if (!isWindows) {
            return {
                osKind: "unknown",
                isWindows: false,
                isAdmin: false,
                warnings: []
            };
        }

        const isAdmin = await this.isRunningAsAdmin();

        return {
            osKind: "windows",
            isWindows: true,
            isAdmin,
            warnings: isAdmin
                ? []
                : [
                    [
                        'Task Sentinel is not running with Administrator privileges.',
                        'Some Windows process data may be incomplete or unavailable.',
                        // commented out to keep logging minimal
                        // 'Affected fields may include user/owner, command line, executable path, parent process details, signatures, hashes, and protected process metadata.',
                        // 'For more accurate FULL_AUDIT results, restart the IDE or terminal as Administrator.',
                    ].join(' '),
                ]
        };
    }

    private async isRunningAsAdmin(): Promise<boolean> {
        const script = `
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    `;

        try {
            const {stdout} = await execFileAsync(
                'powershell.exe',
                ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script],
                {
                    windowsHide: true,
                    maxBuffer: 1024 * 1024,
                },
            );

            return stdout.trim().toLowerCase() === 'true';
        } catch {
            return false;
        }
    }
}