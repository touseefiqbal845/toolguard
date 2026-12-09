import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import {
  JsonLinesReceiptStore,
  createToolEngine,
  defineTool,
  generateEd25519KeyPair,
} from '../src/index.js';

const SECRET = 'cli-test-secret';

describe('CLI (verify, inspect, replay)', () => {
  it('runs verify (valid & tampered), inspect, and replay with fork end-to-end', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'toolguard-cli-'));
    try {
      const receiptsPath = join(dir, 'receipts.jsonl');
      const tracePath = join(dir, 'session.trace.json');
      const forkedPath = join(dir, 'forked.trace.json');

      const tool = defineTool({
        name: 'quote',
        description: 'Get price quote',
        cost: 0.25,
        execute: (input: { item: string }) => ({ item: input.item, price: 49 }),
      });

      const engine = createToolEngine({
        signing: { secret: SECRET },
        receiptStore: new JsonLinesReceiptStore(receiptsPath),
        tools: [tool],
      });

      const ctx = { sessionId: 'cli-sess', actor: 'cli-agent' };
      await engine.execute('quote', { item: 'widget' }, ctx);
      await engine.execute('quote', { item: 'gadget' }, ctx);
      engine.saveTrace('cli-sess', tracePath);

      // 1. Verify valid receipts -> exit 0
      expect(await runCli(['verify', receiptsPath, '--secret', SECRET])).toBe(0);

      // 2. Verify with wrong secret -> exit 1
      expect(await runCli(['verify', receiptsPath, '--secret', 'bad-secret'])).toBe(1);

      // 3. Tamper receipt file -> exit 1
      const lines = readFileSync(receiptsPath, 'utf8').trim().split(/\r?\n/);
      const tamperedObj = JSON.parse(lines[1]!);
      tamperedObj.cost = 999;
      lines[1] = JSON.stringify(tamperedObj);
      const tamperedPath = join(dir, 'tampered.jsonl');
      writeFileSync(tamperedPath, `${lines.join('\n')}\n`, 'utf8');
      expect(await runCli(['verify', tamperedPath, '--secret', SECRET])).toBe(1);

      // 4. Verify Ed25519 receipts via --public-key
      const keys = generateEd25519KeyPair();
      const edReceiptsPath = join(dir, 'ed-receipts.jsonl');
      const pubKeyPath = join(dir, 'pub.pem');
      writeFileSync(pubKeyPath, keys.publicKey, 'utf8');
      const edEngine = createToolEngine({
        signing: { algorithm: 'ed25519', secret: keys.privateKey, publicKey: keys.publicKey },
        receiptStore: new JsonLinesReceiptStore(edReceiptsPath),
        tools: [tool],
      });
      await edEngine.execute('quote', { item: 'ed-item' }, ctx);
      expect(await runCli(['verify', edReceiptsPath, '--public-key', pubKeyPath])).toBe(0);

      // 5. Inspect trace -> exit 0
      expect(await runCli(['inspect', tracePath])).toBe(0);

      // 6. Replay offline -> exit 0
      expect(await runCli(['replay', tracePath])).toBe(0);

      // 7. Replay with fork & override-json & --out -> exit 0 and writes valid forked trace
      expect(
        await runCli([
          'replay',
          tracePath,
          '--fork-step',
          '0',
          '--override-json',
          '{"item":"widget","price":19}',
          '--out',
          forkedPath,
        ]),
      ).toBe(0);
      const forked = JSON.parse(readFileSync(forkedPath, 'utf8'));
      expect(forked.forkedFromStep).toBe(0);
      expect(forked.steps[0].output).toEqual({ item: 'widget', price: 19 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
