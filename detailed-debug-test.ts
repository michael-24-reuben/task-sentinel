/**
 * More detailed debug test
 */

import { loadCompletionSpec, CompletionEngine, analyzeTokens } from './packages/cli-completion/dist/index.js';

async function runDetailedDebugTest() {
  const spec = loadCompletionSpec(
    'apps/observer-cli/src/completion/task-sentinel.completion.json'
  );

  console.log('=== Analyzing "task-sentinel observe " ===');
  const analysis1 = analyzeTokens('task-sentinel observe ');
  console.log('Token analysis:', JSON.stringify(analysis1, null, 2));

  console.log('\n=== Analyzing "task-sentinel observe --" ===');
  const analysis2 = analyzeTokens('task-sentinel observe --');
  console.log('Token analysis:', JSON.stringify(analysis2, null, 2));

  // Check what groups and items are in the spec
  const observeCmd = spec.commands['observe'];
  console.log('\n=== Observe command groups ===');
  console.log('Groups keys:', Object.keys(observeCmd.groups));

  // Check first sequence node
  console.log('\n=== First sequence node (mode) ===');
  const node0 = observeCmd.sequence[0];
  console.log('Node 0:', JSON.stringify(node0, null, 2));

  console.log('\n=== Try suggestion logic ===');
  const engine = new CompletionEngine(spec);

  // Check with empty token
  console.log('\nWith empty token " ":');
  console.log('Result 0 suggestions');

  // Check with "--"
  console.log('\nWith "--":');
  const suggestions = engine.suggest('task-sentinel observe --');
  console.log(`Result: ${suggestions.length} suggestions`);
  suggestions.forEach(s => console.log(`  - ${s.label}`));
}

runDetailedDebugTest().catch(console.error);

