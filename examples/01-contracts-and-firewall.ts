import {
  createToolEngine,
  defineTool,
  formatCounterexamplesForLLM,
  issueCapabilityToken,
  v,
} from '../src/index.js';

const SECRET = 'demo-hmac-secret';

async function main() {
  const issueRefund = defineTool({
    name: 'issue_refund',
    description: 'Refund a customer order',
    requiredScopes: ['billing:refund'],
    inputSchema: v.object({
      orderId: v.string({ minLength: 4 }),
      amount: v.number({ min: 0.01 }),
    }),
    cost: (input) => input.amount,
    preconditions: [
      {
        name: 'daily_refund_cap',
        check: (input, ctx) => {
          const cap = Number(ctx.metadata?.dailyLimit ?? 100);
          if (input.amount > cap) {
            return {
              field: 'amount',
              message: `Requested refund $${input.amount} exceeds agent daily limit $${cap}`,
              expected: `<= ${cap}`,
              actual: input.amount,
              remediationHint: `Issue a refund of at most $${cap} or escalate to a human manager.`,
            };
          }
          return true;
        },
      },
    ],
    execute: (input) => ({
      refundId: `ref_${input.orderId}`,
      status: 'refunded',
      amount: input.amount,
    }),
  });

  const engine = createToolEngine({
    signing: { secret: SECRET },
    requireSignedCapabilityToken: true,
    firewall: {
      maxBudget: 150,
      maxCalls: 5,
      loopDetection: { maxRepeats: 3 },
    },
    tools: [issueRefund],
  });

  const { token } = issueCapabilityToken(SECRET, {
    actor: 'support-agent',
    scopes: ['billing:refund'],
    allowedTools: ['issue_refund'],
    ttlMs: 60_000,
  });

  const ctx = {
    sessionId: 'support-sess-42',
    actor: 'support-agent',
    capabilityToken: token,
    metadata: { dailyLimit: 100 },
  };

  console.log('1) Agent attempts $250 refund (violates precondition):');
  const r1 = await engine.execute('issue_refund', { orderId: 'ORD-1001', amount: 250 }, ctx);
  console.log('   Blocked:', formatCounterexamplesForLLM('issue_refund', r1.error!.code, r1.error!.counterexamples ?? []));

  console.log('\n2) Agent self-corrects to $90 refund:');
  const r2 = await engine.execute('issue_refund', { orderId: 'ORD-1001', amount: 90 }, ctx);
  console.log('   Allowed:', r2.output, '| receipt:', r2.receipt.receiptId);

  console.log('\n3) Prompt-injected agent tries another $80 refund (exceeds $150 session budget):');
  const r3 = await engine.execute('issue_refund', { orderId: 'ORD-1002', amount: 80 }, ctx);
  console.log('   Firewall blocked:', r3.error?.code, '-', r3.error?.message);

  const verification = await engine.verifyReceipts();
  console.log(`\n4) Receipt chain verified: valid=${verification.valid}, count=${verification.count}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
