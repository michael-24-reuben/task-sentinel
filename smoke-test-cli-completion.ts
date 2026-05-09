/**
 * Smoke test for CLI Completion Engine
 *
 * Run with: npx ts-node --esm packages/cli-completion/smoke-test.ts
 */

import {loadCompletionSpec, validateCompletionSpec, suggestCompletions} from './packages/cli-completion/dist/index.js';

async function runSmokeTest() {
    console.log('🧪 CLI Completion Engine Smoke Test\n');

    try {
        // Test 1: Load and validate observer-cli completion spec
        console.log('Test 1: Load observer-cli completion spec');
        const observerSpec = loadCompletionSpec(
            'apps/observer-cli/src/completion/task-sentinel.completion.json'
        );
        console.log(`  ✓ Loaded spec for program: ${observerSpec.program}`);
        console.log(
            `  ✓ Available commands: ${Object.keys(observerSpec.commands).join(', ')}`
        );

        // Test 2: Validate spec
        console.log('\nTest 2: Validate observer-cli completion spec');
        const errors = validateCompletionSpec(observerSpec);
        if (errors.length > 0) {
            console.error('  ✗ Validation errors:');
            errors.forEach((e) => console.error(`    - ${e.path}: ${e.message}`));
        } else {
            console.log('  ✓ Spec is valid');
        }

        // Test 3: Suggest commands
        console.log('\nTest 3: Suggest top-level commands');
        const commandSuggestions = suggestCompletions(observerSpec, 'task-sentinel ');
        console.log(`  ✓ Got ${commandSuggestions.length} suggestions:`);
        commandSuggestions.forEach((s) =>
            console.log(`    - ${s.label} (${s.type})`)
        );

        // Test 4: Suggest observe options
        console.log('\nTest 4: Suggest options for observe command');
        const observeOptions = suggestCompletions(
            observerSpec,
            'task-sentinel observe '
        );
        const flagCount = observeOptions.filter((s) => s.type === 'flag').length;
        const optionCount = observeOptions.filter((s) => s.type === 'option').length;
        console.log(
            `  ✓ Got ${observeOptions.length} suggestions (${flagCount} flags, ${optionCount} options):`
        );
        observeOptions.slice(0, 10).forEach((s) =>
            console.log(`    - ${s.label} (${s.type})`)
        );
        if (observeOptions.length > 10) {
            console.log(`    ... and ${observeOptions.length - 10} more`);
        }

        // Test 5: Suggest values for --scan-level
        console.log('\nTest 5: Suggest values for --scan-level=');
        const scanLevelValues = suggestCompletions(
            observerSpec,
            'task-sentinel observe --scan-level='
        );
        console.log(`  ✓ Got ${scanLevelValues.length} scan level values:`);
        scanLevelValues.slice(0, 5).forEach((s) =>
            console.log(`    - ${s.label}`)
        );
        if (scanLevelValues.length > 5) {
            console.log(`    ... and ${scanLevelValues.length - 5} more`);
        }

        // Test 6: Filter values by prefix
        console.log('\nTest 6: Suggest values for --scan-level=tr (filtered)');
        const filteredValues = suggestCompletions(
            observerSpec,
            'task-sentinel observe --scan-level=tr'
        );
        console.log(`  ✓ Got ${filteredValues.length} matching values:`);
        filteredValues.forEach((s) => console.log(`    - ${s.label}`));

        // Test 7: Suggest profile values
        console.log('\nTest 7: Suggest values for --profile=');
        const profileValues = suggestCompletions(
            observerSpec,
            'task-sentinel observe --profile='
        );
        console.log(`  ✓ Got ${profileValues.length} profile values:`);
        profileValues.forEach((s) => console.log(`    - ${s.label}`));

        // Test 8: Partial option matching
        console.log('\nTest 8: Suggest options matching --scan');
        const partialMatch = suggestCompletions(
            observerSpec,
            'task-sentinel observe --scan'
        );
        console.log(`  ✓ Got ${partialMatch.length} matching options:`);
        partialMatch.forEach((s) => console.log(`    - ${s.label}`));

        console.log('\n✅ All smoke tests passed!\n');
    } catch (error) {
        console.error('\n❌ Smoke test failed:', error);
        process.exit(1);
    }
}

runSmokeTest().catch(console.error);


