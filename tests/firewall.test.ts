import { describe, expect, it } from 'vitest';
import { createToolEngine, defineTool } from '../src/index.js';

const SECRET = 'firewall-test-secret';

describe('Blast-Radius & Budget Firewall', () => {
  it('prevents concurrent budget exhaustion race conditions via atomic reservation', async () => {
    let executedCount = 0;
    const paidApi = defineTool({
      name: 'paid_api',
      description: 'Expensive API call',
      cost: 3,
      execute: async (input: { id: number }) => {
        await new Promise((r) => setTimeout(r, 20));
        executedCount++;
        return { id: input.id };
      },
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      firewall: {
        maxBudget: 10, // Only 3 calls ($9) can fit; 4th ($12) must be blocked!
        loopDetection: false,
      },
      tools: [paidApi],
    });

    const ctx = { sessionId: 'race-session', actor: 'agent' };
    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) => engine.execute('paid_api', { id: i }, ctx)),
    );

    const succeeded = results.filter((r) => r.ok);
    const blocked = results.filter((r) => !r.ok);

    expect(succeeded).toHaveLength(3);
    expect(executedCount).toBe(3);
    expect(blocked).toHaveLength(7);
    expect(blocked.every((r) => r.error?.code === 'FIREWALL_BUDGET_EXCEEDED')).toBe(true);

    const stats = engine.getFirewallStats('race-session');
    expect(stats.totalCost).toBe(9);
    expect(stats.reservedCost).toBe(0);
    expect(stats.inFlight).toBe(0);
  });

  it('enforces maxCalls, rateLimit sliding windows, and concurrencyLimit', async () => {
    let clock = 1000;
    const now = () => clock;

    const tool = defineTool({
      name: 'ping',
      description: 'Ping',
      execute: async (input: { n: number }) => {
        await new Promise((r) => setTimeout(r, 15));
        return input.n;
      },
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      firewall: {
        maxCalls: 4,
        concurrencyLimit: 1,
        rateLimit: { maxCalls: 2, windowMs: 1000 },
        loopDetection: false,
      },
      tools: [tool],
    });

    const ctx = { sessionId: 'rl-sess', actor: 'agent', now };

    // Concurrency test: 2 parallel calls with concurrencyLimit=1
    const [p1, p2] = await Promise.all([
      engine.execute('ping', { n: 1 }, ctx),
      engine.execute('ping', { n: 2 }, ctx),
    ]);
    expect(p1.ok).toBe(true);
    expect(p2.ok).toBe(false);
    expect(p2.error?.code).toBe('FIREWALL_CONCURRENCY_EXCEEDED');

    // Second call within same window succeeds (2/2)
    const c2 = await engine.execute('ping', { n: 3 }, ctx);
    expect(c2.ok).toBe(true);

    // Third call in same 1000ms window is rate-limited
    const c3 = await engine.execute('ping', { n: 4 }, ctx);
    expect(c3.ok).toBe(false);
    expect(c3.error?.code).toBe('FIREWALL_RATE_LIMITED');

    // Advance clock past window -> allowed again
    clock += 1100;
    const c4 = await engine.execute('ping', { n: 5 }, ctx);
    expect(c4.ok).toBe(true);
    const c5 = await engine.execute('ping', { n: 6 }, ctx);
    expect(c5.ok).toBe(true);

    // 5th total call hits maxCalls=4
    clock += 1100;
    const c6 = await engine.execute('ping', { n: 7 }, ctx);
    expect(c6.ok).toBe(false);
    expect(c6.error?.code).toBe('FIREWALL_MAX_CALLS');
  });

  it('detects both exact loops and fuzzy near-duplicate loops', async () => {
    const search = defineTool({
      name: 'search_web',
      description: 'Search',
      execute: (input: { query: string; requestId?: string }) => ({ hits: [input.query] }),
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      firewall: {
        loopDetection: { maxRepeats: 3, similarityThreshold: 0.85 },
      },
      tools: [search],
    });

    // Exact loop
    const ctx1 = { sessionId: 'loop-exact', actor: 'agent' };
    expect((await engine.execute('search_web', { query: 'reset password' }, ctx1)).ok).toBe(true);
    expect((await engine.execute('search_web', { query: 'reset password' }, ctx1)).ok).toBe(true);
    const thirdExact = await engine.execute('search_web', { query: 'reset password' }, ctx1);
    expect(thirdExact.ok).toBe(false);
    expect(thirdExact.error?.code).toBe('FIREWALL_LOOP_DETECTED');

    // Fuzzy loop (changing volatile key + whitespace/casing + tiny wording tweak)
    const ctx2 = { sessionId: 'loop-fuzzy', actor: 'agent' };
    expect(
      (await engine.execute('search_web', { query: 'How to reset user password', requestId: 'req-1' }, ctx2)).ok,
    ).toBe(true);
    expect(
      (await engine.execute('search_web', { query: '  how to reset user password ', requestId: 'req-2' }, ctx2)).ok,
    ).toBe(true);
    const thirdFuzzy = await engine.execute(
      'search_web',
      { query: 'how to reset user passwords', requestId: 'req-3' },
      ctx2,
    );
    expect(thirdFuzzy.ok).toBe(false);
    expect(thirdFuzzy.error?.code).toBe('FIREWALL_LOOP_DETECTED');
  });

  it('trips emergency kill switch / circuit breaker on consecutive failures and allows read-only tools unless blockAllTools is set', async () => {
    const flakyMutate = defineTool({
      name: 'flaky_write',
      description: 'Mutating tool that fails',
      mutating: true,
      execute: () => {
        throw new Error('Downstream 500');
      },
    });
    const safeRead = defineTool({
      name: 'read_status',
      description: 'Read-only status check',
      mutating: false,
      execute: () => ({ status: 'ok' }),
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      firewall: {
        loopDetection: false,
        circuitBreaker: {
          maxConsecutiveFailures: 2,
          blockAllTools: false,
        },
      },
      tools: [flakyMutate, safeRead],
    });

    const ctx = { sessionId: 'cb-sess', actor: 'agent' };
    expect((await engine.execute('flaky_write', {}, ctx)).error?.code).toBe('EXECUTION_ERROR');
    expect((await engine.execute('flaky_write', {}, ctx)).error?.code).toBe('EXECUTION_ERROR');

    // Circuit breaker is now tripped!
    expect(engine.getFirewallStats('cb-sess').killSwitchActive).toBe(true);
    const blockedWrite = await engine.execute('flaky_write', {}, ctx);
    expect(blockedWrite.ok).toBe(false);
    expect(blockedWrite.error?.code).toBe('FIREWALL_KILL_SWITCH_ACTIVE');

    // Read-only tool is still allowed when blockAllTools=false
    const readRes = await engine.execute('read_status', {}, ctx);
    expect(readRes.ok).toBe(true);

    // Manual reset restores execution
    engine.firewall.resetKillSwitch('cb-sess');
    expect(engine.getFirewallStats('cb-sess').killSwitchActive).toBe(false);
  });
});
