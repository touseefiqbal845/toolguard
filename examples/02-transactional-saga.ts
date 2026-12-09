import { createToolEngine, defineTool } from '../src/index.js';

async function main() {
  const state = {
    inventory: { 'GPU-4090': 5 } as Record<string, number>,
    charges: [] as Array<{ chargeId: string; amount: number; refunded: boolean }>,
  };

  const reserveInventory = defineTool({
    name: 'reserve_inventory',
    description: 'Reserve inventory units',
    execute: (input: { sku: string; qty: number }) => {
      state.inventory[input.sku] = (state.inventory[input.sku] ?? 0) - input.qty;
      return { sku: input.sku, qty: input.qty, remaining: state.inventory[input.sku] };
    },
    compensate: (input) => {
      state.inventory[input.sku] = (state.inventory[input.sku] ?? 0) + input.qty;
      return { restored: input.qty, remaining: state.inventory[input.sku] };
    },
  });

  const chargeCard = defineTool({
    name: 'charge_card',
    description: 'Charge customer credit card',
    execute: (input: { amount: number }) => {
      const charge = { chargeId: `ch_${state.charges.length + 1}`, amount: input.amount, refunded: false };
      state.charges.push(charge);
      return charge;
    },
    compensate: (_input, output) => {
      const rec = state.charges.find((c) => c.chargeId === output.chargeId);
      if (rec) rec.refunded = true;
      return { refundedChargeId: output.chargeId };
    },
  });

  const createShipment = defineTool({
    name: 'create_shipment',
    description: 'Book shipping label',
    execute: (input: { address: string }) => {
      if (!input.address.includes(' ')) {
        throw new Error(`Carrier rejected invalid address "${input.address}"`);
      }
      return { trackingId: 'TRK-999' };
    },
  });

  const engine = createToolEngine({
    signing: { secret: 'saga-demo-secret' },
    tools: [reserveInventory, chargeCard, createShipment],
  });

  console.log('Initial state:', JSON.stringify(state));

  const txResult = await engine.transaction(
    { sessionId: 'checkout-1', actor: 'order-agent' },
    async (tx) => {
      await tx.call('reserve_inventory', { sku: 'GPU-4090', qty: 2 });
      await tx.call('charge_card', { amount: 3200 });
      // Step 3 fails -> automatically rolls back charge_card then reserve_inventory!
      await tx.call('create_shipment', { address: 'BAD_ADDRESS' });
    },
  );

  console.log('\nTransaction result:', {
    ok: txResult.ok,
    rolledBack: txResult.rolledBack,
    failedTool: txResult.error?.failedToolName,
    compensation: {
      completeRollback: txResult.compensation?.completeRollback,
      succeeded: txResult.compensation?.succeeded,
    },
  });
  console.log('Final state after rollback:', JSON.stringify(state));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
