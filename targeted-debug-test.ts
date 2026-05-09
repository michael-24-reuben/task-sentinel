/**
 * Targeted debug test - testing internal methods
 */

import { loadCompletionSpec, CompletionEngine, analyzeTokens } from './packages/cli-completion/dist/index.js';

class DebugCompletionEngine extends CompletionEngine {
  public testGetAvailableItems(commandName: string, currentToken: string): string[] {
    const commandSpec = (this as any).spec.commands[commandName];
    const analysis = analyzeTokens(`task-sentinel ${commandName} ${currentToken}`);
    const tokens = analysis.tokens.slice(1); // Remove program name
    const consumedTokens = tokens.slice(1); // Remove command name
    return (this as any).getAvailableItems(commandSpec, consumedTokens, currentToken);
  }
}

async function runTargetedDebugTest() {
  const spec = loadCompletionSpec(
    'apps/observer-cli/src/completion/task-sentinel.completion.json'
  );

  const engine = new DebugCompletionEngine(spec);

  console.log('=== Testing getAvailableItems ===\n');

  console.log('Case 1: After "observe " (empty token)');
  const available1 = engine.testGetAvailableItems('observe', '');
  console.log('Available groups:', available1);

  console.log('\nCase 2: After "observe --" (-- token)');
  const available2 = engine.testGetAvailableItems('observe', '--');
  console.log('Available groups:', available2);

  console.log('\n=== Checking group structure ===');
  const observeCmd = spec.commands['observe'];
  console.log('Groups in observe command:', Object.keys(observeCmd.groups));

  for (const [groupName, group] of Object.entries(observeCmd.groups)) {
    const g = group as any;
    console.log(`\n${groupName}:`);
    console.log(`  - type: ${g.type}`);
    console.log(`  - has items: ${Array.isArray(g.items)}`);
    if (Array.isArray(g.items)) {
      console.log(`  - items count: ${g.items.length}`);
      g.items.forEach((item: any) => {
        console.log(`    - ${item.name}`);
      });
    }

    // Check for nested groups
    const nested = Object.keys(g).filter(k => k !== 'description' && k !== 'type' && k !== 'exclusive' && k !== 'items');
    if (nested.length > 0) {
      console.log(`  - nested properties: ${nested.join(', ')}`);
      nested.forEach(n => {
        const nestedObj = g[n] as any;
        if (nestedObj && typeof nestedObj === 'object' && Array.isArray(nestedObj.items)) {
          console.log(`    ${n}.items count: ${nestedObj.items.length}`);
          nestedObj.items.slice(0, 2).forEach((item: any) => {
            console.log(`      - ${item.name}`);
          });
        }
      });
    }
  }
}

runTargetedDebugTest().catch(console.error);

