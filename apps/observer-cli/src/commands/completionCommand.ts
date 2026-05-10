/**
 * Example completion command for Task Sentinel observer CLI.
 *
 * This demonstrates how to use the CLI Completion Engine to generate
 * shell completion scripts.
 *
 * Usage:
 *   task-sentinel completion powershell  - Generate PowerShell completion script
 *   task-sentinel completion install-powershell  - Show PowerShell installation instructions
 *
 * @example
 *   // Generate and print PowerShell completion
 *   await completionCommand('powershell');
 *
 *   // Get help for installing
 *   await completionCommand('install-powershell');
 */

import {join} from 'path';
import {fileURLToPath} from 'url';
import {
    loadCompletionSpec,
    renderPowerShellCompletion,
    getPowerShellSetupHelp,
} from '@task-sentinel/cli-completion';

const __dirname = join(fileURLToPath(import.meta.url), '..');

/**
 * Handle completion command.
 *
 * @param shell - The shell type ('powershell', 'bash', 'zsh', 'fish', etc.)
 * @param action - Optional action ('install', 'help', etc.)
 */
export async function completionCommand(shell: string, action?: string): Promise<void> {
    // Load the completion spec
    const specPath = join(
        __dirname,
        '..',
        'completion',
        'task-sentinel.completion.json'
    );

    const spec = loadCompletionSpec(specPath);

    // Handle PowerShell
    if (shell === 'powershell' || shell === 'ps' || shell === 'pwsh') {
        if (action === 'help' || action === 'install') {
            console.log(getPowerShellSetupHelp(spec));
        } else {
            // Default: output the completion script
            const script = renderPowerShellCompletion(spec);
            console.log(script);
        }
        return;
    }

    // Handle bash (stub - to be implemented)
    if (shell === 'bash' || shell === 'sh') {
        console.error(
            'Bash completion not yet implemented. Please use PowerShell for now.'
        );
        console.error('Available shells: powershell');
        process.exit(1);
    }

    // Handle zsh (stub - to be implemented)
    if (shell === 'zsh') {
        console.error(
            'Zsh completion not yet implemented. Please use PowerShell for now.'
        );
        console.error('Available shells: powershell');
        process.exit(1);
    }

    // Handle fish (stub - to be implemented)
    if (shell === 'fish') {
        console.error(
            'Fish completion not yet implemented. Please use PowerShell for now.'
        );
        console.error('Available shells: powershell');
        process.exit(1);
    }

    // Unknown shell
    console.error(`Unknown shell: ${shell}`);
    console.error('Available shells: powershell, bash, zsh, fish');
    process.exit(1);
}

/**
 * Parse completion command arguments.
 *
 * Expects format:
 *   task-sentinel completion <shell> [action]
 *
 * Examples:
 *   task-sentinel completion powershell
 *   task-sentinel completion powershell help
 *   task-sentinel completion bash install
 */
export async function parseAndRun(args: string[]): Promise<void> {
    const [shell, action] = args;

    if (!shell) {
        console.error('Usage: task-sentinel completion <shell> [action]');
        console.error('');
        console.error('Shells: powershell, bash, zsh, fish');
        console.error('Actions: help, install');
        console.error('');
        console.error('Examples:');
        console.error('  task-sentinel completion powershell');
        console.error('  task-sentinel completion powershell help');
        process.exit(1);
    }

    await completionCommand(shell, action);
}

