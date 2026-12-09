import {
  ReplayEngine,
  createToolEngine,
  defineTool,
  diffTraces,
} from '../src/index.js';

async function main() {
  let apiCalls = 0;

  const lookupPrice = defineTool({
    name: 'lookup_price',
    description: 'Fetch product price from external API',
    cost: 0.02,
    execute: (input: { sku: string }) => {
      apiCalls++;
      return { sku: input.sku, priceUsd: 999, inStock: false }; // Simulated outage/buggy response
    },
  });

  const placeOrder = defineTool({
    name: 'place_order',
    description: 'Place customer order',
    cost: 0.05,
    execute: (input: { sku: string; priceUsd: number }) => ({
      ordered: true,
      sku: input.sku,
      total: input.priceUsd,
    }),
  });

  const engine = createToolEngine({
    signing: { secret: 'replay-demo-secret' },
    tools: [lookupPrice, placeOrder],
  });

  // 1) Record production run
  const ctx = { sessionId: 'prod-session-7', actor: 'shopping-agent' };
  const p = await engine.execute<{ sku: string; priceUsd: number }>('lookup_price', { sku: 'CHAIR-1' }, ctx);
  await engine.execute('place_order', { sku: 'CHAIR-1', priceUsd: p.output!.priceUsd }, ctx);
  const originalTrace = engine.getTrace('prod-session-7');
  console.log(`1) Recorded trace ${originalTrace.traceId} (${originalTrace.steps.length} steps, live API calls=${apiCalls})`);

  // 2) Replay completely offline (0 real API calls)
  const replayer = new ReplayEngine();
  const offline = replayer.replayOffline(originalTrace);
  console.log(`2) Offline replay: liveExecutions=${offline.liveExecutions}, parityOk=${offline.parityOk}, live API calls still=${apiCalls}`);

  // 3) Fork at step 0 with fixed price response & re-run step 1 live
  const forked = await replayer.forkAt(originalTrace, 0, {
    overrideOutput: { sku: 'CHAIR-1', priceUsd: 199, inStock: true },
    liveExecutor: engine,
    continuation: async (forkCtx) => {
      const fixed = forkCtx.priorSteps[0]?.output as { sku: string; priceUsd: number };
      await forkCtx.call('place_order', { sku: fixed.sku, priceUsd: fixed.priceUsd });
    },
  });

  const diff = diffTraces(originalTrace, forked.trace);
  console.log(`3) Forked trace ${forked.traceId} (live API calls still=${apiCalls})`);
  console.log('   Diff summary:', diff.summary);
  console.log('   Step 1 original output:', originalTrace.steps[1]?.output);
  console.log('   Step 1 forked output:  ', forked.trace.steps[1]?.output);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
