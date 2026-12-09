import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  JsonLinesReceiptStore,
  attenuateCapabilityToken,
  createToolEngine,
  defineTool,
  formatCounterexamplesForLLM,
  generateEd25519KeyPair,
  issueCapabilityToken,
  loadReceiptsFromFile,
  v,
  verifyCapabilityToken,
  verifyReceiptChain,
} from '../src/index.js';

const SECRET = 'super-secret-hmac-key-for-tests';

describe('Contracts, Capabilities & Signed Receipts', () => {
  it('validates input with built-in zero-dep validator and duck-typed Zod/Standard Schema', async () => {
    const builtInTool = defineTool({
      name: 'refund',
      description: 'Issue refund',
      inputSchema: v.object({
        orderId: v.string({ minLength: 3 }),
        amount: v.number({ min: 1, max: 1000 }),
        reason: v.enum(['damaged', 'late', 'other']).optional(),
      }),
      execute: ({ orderId, amount }) => ({ refunded: true, orderId, amount }),
    });

    const zodLikeTool = defineTool({
      name: 'zod_tool',
      description: 'Duck-typed Zod schema',
      inputSchema: {
        safeParse(val: unknown) {
          if (typeof val === 'object' && val !== null && typeof (val as any).email === 'string' && (val as any).email.includes('@')) {
            return { success: true as const, data: val as { email: string } };
          }
          return {
            success: false as const,
            error: { issues: [{ path: ['email'], message: 'Invalid email address' }] },
          };
        },
      },
      execute: (input) => ({ sentTo: input.email }),
    });

    const stdSchemaTool = defineTool({
      name: 'std_tool',
      description: 'Duck-typed Standard Schema v1',
      inputSchema: {
        '~standard': {
          version: 1,
          vendor: 'custom',
          validate(val: unknown) {
            if (typeof val === 'object' && val !== null && typeof (val as any).id === 'number') {
              return { value: val as { id: number } };
            }
            return { issues: [{ path: ['id'], message: 'Expected numeric id' }] };
          },
        },
      },
      execute: (input) => ({ ok: true, id: input.id }),
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      tools: [builtInTool, zodLikeTool, stdSchemaTool],
    });
    const ctx = { sessionId: 's1', actor: 'agent-1' };

    const badBuiltIn = await engine.execute('refund', { orderId: 'x', amount: -5 }, ctx);
    expect(badBuiltIn.ok).toBe(false);
    expect(badBuiltIn.error?.code).toBe('SCHEMA_VALIDATION_FAILED');
    expect(badBuiltIn.error?.counterexamples?.length).toBeGreaterThanOrEqual(2);

    const goodBuiltIn = await engine.execute('refund', { orderId: 'ord-123', amount: 50 }, ctx);
    expect(goodBuiltIn.ok).toBe(true);

    const badZod = await engine.execute('zod_tool', { email: 'not-an-email' }, ctx);
    expect(badZod.ok).toBe(false);
    expect(badZod.error?.code).toBe('SCHEMA_VALIDATION_FAILED');

    const goodZod = await engine.execute('zod_tool', { email: 'user@example.com' }, ctx);
    expect(goodZod.ok).toBe(true);

    const badStd = await engine.execute('std_tool', { id: 'abc' }, ctx);
    expect(badStd.ok).toBe(false);
    const goodStd = await engine.execute('std_tool', { id: 42 }, ctx);
    expect(goodStd.ok).toBe(true);
  });

  it('enforces preconditions and returns structured counterexamples enabling LLM self-correction', async () => {
    const issueRefund = defineTool({
      name: 'issue_refund',
      description: 'Issue a customer refund',
      inputSchema: v.object({
        orderId: v.string(),
        amount: v.number({ min: 0.01 }),
      }),
      preconditions: [
        {
          name: 'within_daily_limit',
          check: (input, ctx) => {
            const limit = Number(ctx.metadata?.dailyLimit ?? 100);
            if (input.amount > limit) {
              return {
                field: 'amount',
                message: `Refund amount $${input.amount} exceeds daily limit $${limit}`,
                expected: `<= ${limit}`,
                actual: input.amount,
                remediationHint: `Reduce amount to <= ${limit} or escalate to a supervisor.`,
              };
            }
            return true;
          },
        },
      ],
      execute: (input) => ({ refundId: `rf_${input.orderId}`, amount: input.amount }),
    });

    const engine = createToolEngine({ signing: { secret: SECRET }, tools: [issueRefund] });
    const ctx = { sessionId: 's-pre', actor: 'support-bot', metadata: { dailyLimit: 100 } };

    // Turn 1: LLM attempts $250 -> blocked with structured counterexample
    const attempt1 = await engine.execute('issue_refund', { orderId: 'ord-9', amount: 250 }, ctx);
    expect(attempt1.ok).toBe(false);
    expect(attempt1.error?.code).toBe('PRECONDITION_FAILED');
    const feedback = formatCounterexamplesForLLM(
      'issue_refund',
      attempt1.error!.code,
      attempt1.error!.counterexamples ?? [],
    );
    expect(feedback.blocked).toBe(true);
    expect(feedback.violations[0]?.remediationHint).toContain('<= 100');

    // Turn 2: LLM self-corrects to $100 -> allowed
    const attempt2 = await engine.execute('issue_refund', { orderId: 'ord-9', amount: 100 }, ctx);
    expect(attempt2.ok).toBe(true);
    expect(attempt2.output).toEqual({ refundId: 'rf_ord-9', amount: 100 });
  });

  it('enforces signed capability tokens (expiry, actor match, tool allowlist, arg constraints, attenuation)', async () => {
    let nowMs = 1_700_000_000_000;
    const now = () => nowMs;

    const transfer = defineTool({
      name: 'transfer',
      description: 'Transfer funds',
      requiredScopes: ['payments:write'],
      execute: (input: { amount: number; currency: string }) => ({ transferred: input.amount }),
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      requireSignedCapabilityToken: true,
      tools: [transfer],
    });

    // Missing token -> fail closed
    const noToken = await engine.execute(
      'transfer',
      { amount: 50, currency: 'USD' },
      { sessionId: 's-cap', actor: 'agent-a', scopes: ['payments:write'], now },
    );
    expect(noToken.ok).toBe(false);
    expect(noToken.error?.code).toBe('CAPABILITY_DENIED');

    // Valid token with arg constraints
    const { token } = issueCapabilityToken(SECRET, {
      actor: 'agent-a',
      scopes: ['payments:write', 'payments:read'],
      allowedTools: ['transfer'],
      argConstraints: {
        transfer: {
          amount: { max: 200 },
          currency: { eq: 'USD' },
        },
      },
      ttlMs: 10_000,
      now,
    });

    // Valid call
    const okRes = await engine.execute(
      'transfer',
      { amount: 150, currency: 'USD' },
      { sessionId: 's-cap', actor: 'agent-a', capabilityToken: token, now },
    );
    expect(okRes.ok).toBe(true);

    // Violates arg constraint (amount > 200)
    const tooMuch = await engine.execute(
      'transfer',
      { amount: 500, currency: 'USD' },
      { sessionId: 's-cap', actor: 'agent-a', capabilityToken: token, now },
    );
    expect(tooMuch.ok).toBe(false);
    expect(tooMuch.error?.code).toBe('CAPABILITY_DENIED');

    // Wrong actor trying to replay stolen token
    const wrongActor = await engine.execute(
      'transfer',
      { amount: 50, currency: 'USD' },
      { sessionId: 's-cap', actor: 'evil-agent', capabilityToken: token, now },
    );
    expect(wrongActor.ok).toBe(false);
    expect(wrongActor.error?.code).toBe('CAPABILITY_DENIED');

    // Attenuated token cannot escalate scopes
    const attenuated = attenuateCapabilityToken(token, SECRET, {
      scopes: ['payments:read', 'admin:all'], // admin:all must be stripped!
      ttlMs: 60_000, // capped to parent remaining TTL
      now,
    });
    expect(attenuated.claims.scopes).toEqual(['payments:read']);
    expect(attenuated.claims.expiresAt).toBe(nowMs + 10_000);

    const attenuatedRes = await engine.execute(
      'transfer',
      { amount: 50, currency: 'USD' },
      { sessionId: 's-cap', actor: 'agent-a', capabilityToken: attenuated.token, now },
    );
    expect(attenuatedRes.ok).toBe(false);
    expect(attenuatedRes.error?.code).toBe('CAPABILITY_DENIED');

    // Tampered token rejected
    const tampered = `${token.slice(0, -4)}ffff`;
    expect(verifyCapabilityToken(tampered, SECRET, now).valid).toBe(false);

    // Expired token rejected
    nowMs += 20_000;
    const expiredRes = await engine.execute(
      'transfer',
      { amount: 50, currency: 'USD' },
      { sessionId: 's-cap', actor: 'agent-a', capabilityToken: token, now },
    );
    expect(expiredRes.ok).toBe(false);
    expect(expiredRes.error?.code).toBe('CAPABILITY_DENIED');
  });

  it('detects receipt chain tampering, deletion, reordering, wrong secret, and supports Ed25519 + JSONL persistence', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'toolguard-rcpt-'));
    try {
      const jsonlPath = join(dir, 'receipts.jsonl');
      const store = new JsonLinesReceiptStore(jsonlPath);

      const echo = defineTool({
        name: 'echo',
        description: 'Echo value',
        mutating: false,
        execute: (input: { n: number }) => ({ n: input.n }),
      });

      const engine = createToolEngine({
        signing: { secret: SECRET },
        receiptStore: store,
        tools: [echo],
      });

      const ctx = { sessionId: 's-chain', actor: 'auditor' };
      await engine.execute('echo', { n: 1 }, ctx);
      await engine.execute('echo', { n: 2 }, ctx);
      await engine.execute('echo', { n: 3 }, ctx);

      const loaded = loadReceiptsFromFile(jsonlPath);
      expect(loaded).toHaveLength(3);
      expect(verifyReceiptChain(loaded, SECRET).valid).toBe(true);

      // 1. Wrong secret
      const wrongSecret = verifyReceiptChain(loaded, 'wrong-secret');
      expect(wrongSecret.valid).toBe(false);
      expect(wrongSecret.errors[0]?.reason).toBe('INVALID_SIGNATURE');

      // 2. Tamper payload
      const tampered = structuredClone(loaded);
      tampered[1]!.cost = 9999;
      const tamperRes = verifyReceiptChain(tampered, SECRET);
      expect(tamperRes.valid).toBe(false);
      expect(tamperRes.errors.some((e) => e.index === 1 && e.reason === 'RECEIPT_HASH_MISMATCH')).toBe(true);

      // 3. Delete middle entry
      const deleted = [loaded[0]!, loaded[2]!];
      const delRes = verifyReceiptChain(deleted, SECRET);
      expect(delRes.valid).toBe(false);
      expect(delRes.errors.some((e) => e.index === 1 && e.reason === 'SEQUENCE_MISMATCH')).toBe(true);
      expect(delRes.errors.some((e) => e.index === 1 && e.reason === 'PREV_HASH_MISMATCH')).toBe(true);

      // 4. Reorder entries
      const swapped = [loaded[1]!, loaded[0]!, loaded[2]!];
      const swapRes = verifyReceiptChain(swapped, SECRET);
      expect(swapRes.valid).toBe(false);

      // 5. Ed25519 asymmetric signing & verification
      const keys = generateEd25519KeyPair();
      const edEngine = createToolEngine({
        signing: { algorithm: 'ed25519', secret: keys.privateKey, publicKey: keys.publicKey },
        tools: [echo],
      });
      await edEngine.execute('echo', { n: 10 }, ctx);
      const edReceipts = await edEngine.getReceipts();
      expect(verifyReceiptChain(edReceipts, { algorithm: 'ed25519', publicKey: keys.publicKey }).valid).toBe(true);
      const otherKeys = generateEd25519KeyPair();
      expect(verifyReceiptChain(edReceipts, { algorithm: 'ed25519', publicKey: otherKeys.publicKey }).valid).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
