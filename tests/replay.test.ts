import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ReplayEngine,
  TraceRecorder,
  createToolEngine,
  defineTool,
  diffTraces,
} from '../src/index.js';

const SECRET = 'replay-test-secret';

describe('Deterministic Replay & Time-Travel Debugger', () => {
  it('replays a recorded trace offline with zero live executions, forks mid-flight, and diffs branches', async () => {
    let liveFetchCount = 0;
    let liveEmailCount = 0;

    const fetchWeather = defineTool({
      name: 'fetch_weather',
      description: 'Fetch weather',
      cost: 0.05,
      execute: (input: { city: string }) => {
        liveFetchCount++;
        return { city: input.city, tempC: 42, storm: true };
      },
    });

    const sendAlert = defineTool({
      name: 'send_alert',
      description: 'Send weather alert',
      cost: 0.1,
      execute: (input: { message: string }) => {
        liveEmailCount++;
        return { sent: true, message: input.message };
      },
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      tools: [fetchWeather, sendAlert],
    });

    const ctx = { sessionId: 'prod-1', actor: 'weather-bot' };
    await engine.execute('fetch_weather', { city: 'Lahore' }, ctx);
    await engine.execute('send_alert', { message: 'Heatwave warning: 42C' }, ctx);

    expect(liveFetchCount).toBe(1);
    expect(liveEmailCount).toBe(1);

    // Save & load trace round-trip
    const dir = mkdtempSync(join(tmpdir(), 'toolguard-trace-'));
    try {
      const traceFile = join(dir, 'prod.trace.json');
      engine.saveTrace('prod-1', traceFile);
      const loadedTrace = TraceRecorder.loadFromFile(traceFile);
      expect(loadedTrace.steps).toHaveLength(2);

      // 1. Offline replay -> ZERO live calls
      const replayer = new ReplayEngine();
      const offline = replayer.replayOffline(loadedTrace);
      expect(offline.liveExecutions).toBe(0);
      expect(offline.replayedSteps).toBe(2);
      expect(offline.parityOk).toBe(true);
      expect(liveFetchCount).toBe(1);
      expect(liveEmailCount).toBe(1);

      // Identical trace diff
      const sameDiff = diffTraces(loadedTrace, offline.trace);
      expect(sameDiff.identical).toBe(true);
      expect(sameDiff.divergedAtStep).toBeNull();

      // 2. Time-travel fork at step 0 with overridden tool response + live continuation
      const forked = await replayer.forkAt(loadedTrace, 0, {
        overrideOutput: { city: 'Lahore', tempC: 24, storm: false },
        liveExecutor: engine,
        continuation: async (forkCtx) => {
          const weather = forkCtx.priorSteps[0]?.output as { tempC: number };
          await forkCtx.call('send_alert', { message: `Pleasant weather: ${weather.tempC}C` });
        },
      });

      // fetch_weather was NOT called live again (still 1), only send_alert ran live on the fork (now 2)!
      expect(liveFetchCount).toBe(1);
      expect(liveEmailCount).toBe(2);
      expect(forked.forkedFromStep).toBe(0);
      expect(forked.trace.parentTraceId).toBe(loadedTrace.traceId);

      // 3. Diff original vs forked branch
      const branchDiff = diffTraces(loadedTrace, forked.trace);
      expect(branchDiff.identical).toBe(false);
      expect(branchDiff.divergedAtStep).toBe(0);
      expect(branchDiff.stepDiffs[0]?.status).toBe('modified');
      expect(branchDiff.stepDiffs[1]?.status).toBe('modified');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
