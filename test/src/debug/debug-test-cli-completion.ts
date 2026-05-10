/**
 * Debug smoke test for CLI Completion Engine
 *
 * Run with: npx ts-node --esm debug-test-cli-completion.ts
 */

import {loadCompletionSpec, CompletionEngine} from '@task-sentinel/cli-completion';

async function runDebugTest() {
    console.log('🔍 CLI Completion Engine Debug Test\n');

    try {
        const spec = loadCompletionSpec(
            'apps/observer-cli/src/completion/task-sentinel.completion.json'
        );

        console.log('Loaded spec for program:', spec.program);
        console.log('Available commands:', Object.keys(spec.commands));

        const observeCommand = spec.commands['observe'];
        console.log('\nObserve command:');
        console.log('  Usage:', observeCommand.usage);
        console.log('  Sequence nodes:', observeCommand.sequence.length);
        observeCommand.sequence.forEach((node, i) => {
            console.log(
                `    [${i}] kind=${node.kind}, accepts=${JSON.stringify(node.accepts)}`
            );
        });

        console.log('  Groups:', Object.keys(observeCommand.groups));
        observeCommand.groups["field"]?.items?.forEach(item => {
            console.log(`    - field.items: ${item.name}`);
        });

        console.log('\n--- Test: Suggest options for "task-sentinel observe " ---');
        const engine = new CompletionEngine(spec);
        const suggestions = engine.suggest('task-sentinel observe ');
        console.log(`Got ${suggestions.length} suggestions:`);
        suggestions.forEach((s) => console.log(`  - ${s.label} (${s.type})`));

        console.log('\n--- Test: Suggest options for "task-sentinel observe --" ---');
        const suggestions2 = engine.suggest('task-sentinel observe --');
        console.log(`Got ${suggestions2.length} suggestions:`);
        suggestions2.slice(0, 10).forEach((s) => console.log(`  - ${s.label} (${s.type})`));
    } catch (error) {
        console.error('Debug test error:', error);
    }
}

runDebugTest().catch(console.error);

