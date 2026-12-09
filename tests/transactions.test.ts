import { describe, expect, it } from 'vitest';
import { createToolEngine, defineTool } from '../src/index.js';

const SECRET = 'saga-test-secret';

describe('Transactional Tool Calling (Saga Engine)', () => {
  it('commits cleanly on multi-step success and supports idempotency keys', async () => {
    const log: string[] = [];
    const reserve = defineTool({
      name: 'reserve_inventory',
      description: 'Reserve SKU',
      execute: (input: { sku: string }) => {
        log.push(`reserve:${input.sku}`);
        return { reservationId: `res_${input.sku}` };
      },
      compensate: (_input, output) => {
        log.push(`release:${output.reservationId}`);
      },
    });
    const charge = defineTool({
      name: 'charge_card',
      description: 'Charge payment',
      execute: (input: { amount: number }) => {
        log.push(`charge:${input.amount}`);
        return { chargeId: `ch_${input.amount}` };
      },
      compensate: (_input, output) => {
        log.push(`refund:${output.chargeId}`);
      },
    });

    const engine = createToolEngine({ signing: { secret: SECRET }, tools: [reserve, charge] });
    const ctx = { sessionId: 'tx-ok', actor: 'checkout-agent' };

    const res = await engine.transaction(ctx, async (tx) => {
      const r1 = await tx.call<{ reservationId: string }>(
        'reserve_inventory',
        { sku: 'LAPTOP-1' },
        { idempotencyKey: 'idem-res-1' },
      );
      // Duplicate call with same idempotencyKey must NOT execute twice
      const r1Dup = await tx.call<{ reservationId: string }>(
        'reserve_inventory',
        { sku: 'LAPTOP-1' },
        { idempotencyKey: 'idem-res-1' },
      );
      expect(r1Dup).toEqual(r1);

      const c1 = await tx.call<{ chargeId: string }>('charge_card', { amount: 999 });
      return { r1, c1 };
    });

    expect(res.ok).toBe(true);
    expect(res.rolledBack).toBe(false);
    expect(log).toEqual(['reserve:LAPTOP-1', 'charge:999']);
  });

  it('rolls back steps 2 and 1 in strict reverse order when step 3 fails', async () => {
    const events: string[] = [];

    const step1 = defineTool({
      name: 'create_order',
      description: 'Create order',
      execute: (input: { id: string }) => {
        events.push(`exec:order:${input.id}`);
        return { orderId: input.id };
      },
      compensate: (_input, output) => {
        events.push(`undo:order:${output.orderId}`);
        return { deleted: output.orderId };
      },
    });

    const step2 = defineTool({
      name: 'charge_payment',
      description: 'Charge payment',
      execute: (input: { amount: number }) => {
        events.push(`exec:charge:${input.amount}`);
        return { paymentId: `pay_${input.amount}` };
      },
      compensate: (_input, output) => {
        events.push(`undo:charge:${output.paymentId}`);
        return { refunded: output.paymentId };
      },
    });

    const step3 = defineTool({
      name: 'book_shipping',
      description: 'Book shipping',
      preconditions: [
        {
          name: 'valid_zip',
          check: (input: { zip: string }) =>
            /^\d{5}$/.test(input.zip)
              ? true
              : { field: 'zip', message: 'Invalid 5-digit ZIP code' },
        },
      ],
      execute: (input: { zip: string }) => {
        events.push(`exec:ship:${input.zip}`);
        return { tracking: 'TRK-1' };
      },
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      tools: [step1, step2, step3],
    });
    const ctx = { sessionId: 'tx-rollback', actor: 'agent' };

    const txRes = await engine.transaction(ctx, async (tx) => {
      await tx.call('create_order', { id: 'ORD-77' });
      await tx.call('charge_payment', { amount: 120 });
      // Step 3 fails precondition -> must roll back step 2 then step 1!
      await tx.call('book_shipping', { zip: 'INVALID' });
    });

    expect(txRes.ok).toBe(false);
    expect(txRes.rolledBack).toBe(true);
    expect(txRes.error?.code).toBe('PRECONDITION_FAILED');
    expect(txRes.error?.failedStepIndex).toBe(2);
    expect(txRes.compensation?.completeRollback).toBe(true);
    expect(txRes.compensation?.succeeded).toBe(2);

    // Verify strict reverse order
    expect(events).toEqual([
      'exec:order:ORD-77',
      'exec:charge:120',
      'undo:charge:pay_120',
      'undo:order:ORD-77',
    ]);

    // Receipts must include both forward steps and compensations and remain hash-chain valid!
    const receipts = await engine.getReceipts();
    expect(receipts.filter((r) => r.decision === 'compensated')).toHaveLength(2);
    expect((await engine.verifyReceipts()).valid).toBe(true);
  });

  it('compensates failing step itself when a postcondition fails after execute()', async () => {
    const events: string[] = [];

    const debit = defineTool({
      name: 'debit_wallet',
      description: 'Debit wallet',
      execute: (input: { amount: number }) => {
        events.push(`debit:${input.amount}`);
        return { newBalance: -50 }; // Negative balance violates postcondition!
      },
      postconditions: [
        {
          name: 'non_negative_balance',
          check: (_input, output) =>
            output.newBalance >= 0
              ? true
              : { field: 'newBalance', message: 'Wallet balance dropped below zero', actual: output.newBalance },
        },
      ],
      compensate: (input) => {
        events.push(`credit_back:${input.amount}`);
      },
    });

    const engine = createToolEngine({ signing: { secret: SECRET }, tools: [debit] });
    const txRes = await engine.transaction(
      { sessionId: 'tx-post', actor: 'agent' },
      async (tx) => {
        await tx.call('debit_wallet', { amount: 200 });
      },
    );

    expect(txRes.ok).toBe(false);
    expect(txRes.error?.code).toBe('POSTCONDITION_FAILED');
    expect(txRes.rolledBack).toBe(true);
    expect(events).toEqual(['debit:200', 'credit_back:200']);
  });

  it('retries flaky compensators and reports partial rollback failures accurately', async () => {
    let retryCompAttempts = 0;

    const flakyUndoTool = defineTool({
      name: 'flaky_undo',
      description: 'Compensator succeeds on 2nd try',
      execute: () => ({ id: 'a1' }),
      compensate: () => {
        retryCompAttempts++;
        if (retryCompAttempts < 2) {
          throw new Error('Temporary undo timeout');
        }
        return { undone: true };
      },
    });

    const brokenUndoTool = defineTool({
      name: 'broken_undo',
      description: 'Compensator always fails',
      execute: () => ({ id: 'b1' }),
      compensate: () => {
        throw new Error('Permanent undo outage');
      },
    });

    const boomTool = defineTool({
      name: 'boom',
      description: 'Throws',
      execute: () => {
        throw new Error('Step 3 boom');
      },
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      tools: [flakyUndoTool, brokenUndoTool, boomTool],
    });

    const res = await engine.transaction(
      { sessionId: 'tx-retry', actor: 'agent' },
      async (tx) => {
        await tx.call('flaky_undo', {});
        await tx.call('broken_undo', {});
        await tx.call('boom', {});
      },
      { compensationRetry: { maxRetries: 2, backoffMs: 5 } },
    );

    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('COMPENSATION_FAILED');
    expect(res.compensation?.completeRollback).toBe(false);
    expect(res.compensation?.succeeded).toBe(1);
    expect(res.compensation?.failed).toBe(1);
    expect(retryCompAttempts).toBe(2);
    expect((await engine.verifyReceipts()).valid).toBe(true);
  });
});
