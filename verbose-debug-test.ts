/**
 * Test to debug why options are not being suggested
 */

import { loadCompletionSpec, CompletionEngine, analyzeTokens } from './packages/cli-completion/dist/index.js';

class VerboseCompletionEngine extends CompletionEngine {
  public debugSuggest(commandLine: string): void {
    const analysis = analyzeTokens(commandLine);
    console.log('Analysis:', {
      tokens: analysis.tokens,
      currentToken: analysis.currentToken,
      isValueContext: analysis.isValueContext,
    });

    const relevantTokens = analysis.tokens.slice(
      analysis.tokens[0] === (this as any).spec.program ? 1 : 0
    );
    console.log('Relevant tokens:', relevantTokens);

    if (!relevantTokens.length) {
      console.log('No command - would suggest commands');
      return;
    }

    const commandName = relevantTokens[0];
    const commandSpec = (this as any).spec.commands[commandName];
    if (!commandSpec) {
      console.log('Unknown command - would suggest commands');
      return;
    }

    const remainingTokens = relevantTokens.slice(1);
    console.log('Remaining tokens:', remainingTokens);
    console.log('Current token:', JSON.stringify(analysis.currentToken));

    const availableItems = (this as any).getAvailableItems(
      commandSpec,
      remainingTokens,
      analysis.currentToken
    );
    console.log('Available groups:', availableItems);

    // Now simulate getting items from each group
    for (const groupName of availableItems) {
      const items = (this as any).getItemsFromGroup(commandSpec.groups, groupName);
      console.log(`  Group "${groupName}": ${items.length} items`);
      items.forEach((item: any) => {
        console.log(`    - ${item.name}`);
      });
    }
  }
}

async function test() {
  const spec = loadCompletionSpec(
    'apps/observer-cli/src/completion/task-sentinel.completion.json'
  );

  const engine = new VerboseCompletionEngine(spec);

  console.log('=== Test: "task-sentinel observe " ===\n');
  engine.debugSuggest('task-sentinel observe ');

  console.log('\n=== Test: "task-sentinel observe --" ===\n');
  engine.debugSuggest('task-sentinel observe --');
}

test().catch(console.error);

