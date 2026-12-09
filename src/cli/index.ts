import { readFileSync, writeFileSync } from 'node:fs';
import { verifyReceiptChain } from '../receipts/ledger.js';
import { loadReceiptsFromFile } from '../receipts/store.js';
import { TraceRecorder } from '../replay/recorder.js';
import { ReplayEngine, diffTraces } from '../replay/replayer.js';

function printUsage(): void {
  console.log(`toolguard — Tool Execution Engine CLI

Usage:
  toolguard verify <receipts-file> --secret <key>
  toolguard verify <receipts-file> --public-key <pem-file>
  toolguard inspect <trace-file>
  toolguard replay <trace-file> [--fork-step <n>] [--override-json <json>] [--out <file>]
  toolguard --help
`);
}

function parseFlags(args: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (!token) continue;
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (token === '-h') {
      flags['help'] = true;
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function cmdVerify(positional: string[], flags: Record<string, string | boolean>): number {
  const filePath = positional[0];
  if (!filePath) {
    console.error('Error: missing <receipts-file> argument.');
    return 2;
  }
  const secret = typeof flags['secret'] === 'string' ? flags['secret'] : undefined;
  const publicKeyFile = typeof flags['public-key'] === 'string' ? flags['public-key'] : undefined;

  if (!secret && !publicKeyFile) {
    console.error('Error: provide --secret <key> or --public-key <pem-file>.');
    return 2;
  }

  let receipts;
  try {
    receipts = loadReceiptsFromFile(filePath);
  } catch (err) {
    console.error(`Error loading receipts file: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  const keyConfig = publicKeyFile
    ? { algorithm: 'ed25519' as const, publicKey: readFileSync(publicKeyFile, 'utf8') }
    : { algorithm: 'hmac-sha256' as const, secret: secret! };

  const result = verifyReceiptChain(receipts, keyConfig);

  if (result.valid) {
    console.log(`VALID: Verified ${result.count} receipt(s). Hash chain and signatures intact.`);
    return 0;
  }

  console.error(`INVALID: Verification failed with ${result.errors.length} error(s) across ${result.count} receipt(s):`);
  for (const err of result.errors) {
    console.error(`  - [index ${err.index}] (${err.receiptId}) ${err.reason}: ${err.message}`);
  }
  return 1;
}

function cmdInspect(positional: string[]): number {
  const filePath = positional[0];
  if (!filePath) {
    console.error('Error: missing <trace-file> argument.');
    return 2;
  }

  let trace;
  try {
    trace = TraceRecorder.loadFromFile(filePath);
  } catch (err) {
    console.error(`Error loading trace file: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  const totalCost = trace.steps.reduce((sum, s) => sum + s.cost, 0);
  const blocked = trace.steps.filter((s) => s.decision === 'denied').length;
  const compensated = trace.steps.filter((s) => s.decision === 'compensated').length;

  console.log(`Trace ID:   ${trace.traceId}`);
  console.log(`Session ID: ${trace.sessionId}`);
  console.log(`Version:    ${trace.version}`);
  if (trace.parentTraceId) {
    console.log(`Parent:     ${trace.parentTraceId} (forked at step ${trace.forkedFromStep})`);
  }
  console.log(`Steps:      ${trace.steps.length} (blocked: ${blocked}, compensated: ${compensated})`);
  console.log(`Total Cost: ${totalCost.toFixed(4)}`);
  console.log('--- Timeline ---');

  for (const step of trace.steps) {
    const tag = step.decision.toUpperCase().padEnd(11);
    const txTag = step.transactionId ? ` [tx:${step.transactionId.slice(0, 10)}]` : '';
    const apprTag = step.approvalId ? ` [appr:${step.approvalId}]` : '';
    const errTag = step.error ? ` -> ${step.error.code}: ${step.error.message}` : '';
    console.log(
      `  #${step.stepIndex} [${tag}] ${step.toolName} (${step.durationMs}ms, cost=${step.cost})${txTag}${apprTag} rcpt=${step.receipt.receiptHash.slice(0, 10)}${errTag}`,
    );
  }

  return 0;
}

async function cmdReplay(
  positional: string[],
  flags: Record<string, string | boolean>,
): Promise<number> {
  const filePath = positional[0];
  if (!filePath) {
    console.error('Error: missing <trace-file> argument.');
    return 2;
  }

  let trace;
  try {
    trace = TraceRecorder.loadFromFile(filePath);
  } catch (err) {
    console.error(`Error loading trace file: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  const replayer = new ReplayEngine();
  const forkStepRaw = typeof flags['fork-step'] === 'string' ? flags['fork-step'] : undefined;
  const overrideRaw = typeof flags['override-json'] === 'string' ? flags['override-json'] : undefined;
  const outPath = typeof flags['out'] === 'string' ? flags['out'] : undefined;

  if (forkStepRaw !== undefined) {
    const forkStep = Number(forkStepRaw);
    if (!Number.isInteger(forkStep) || forkStep < 0 || forkStep >= trace.steps.length) {
      console.error(`Error: --fork-step must be an integer between 0 and ${Math.max(0, trace.steps.length - 1)}.`);
      return 2;
    }

    let overrideOutput: unknown;
    let hasOverride = false;
    if (overrideRaw !== undefined) {
      try {
        overrideOutput = JSON.parse(overrideRaw);
        hasOverride = true;
      } catch (err) {
        console.error(`Error parsing --override-json: ${err instanceof Error ? err.message : String(err)}`);
        return 2;
      }
    }

    const result = await replayer.forkAt(trace, forkStep, {
      ...(hasOverride ? { overrideOutput } : {}),
    });
    const diff = diffTraces(trace, result.trace);

    console.log(`Forked trace ${result.traceId} from ${trace.traceId} at step ${forkStep}`);
    console.log(`Live executions: ${result.liveExecutions}, Replayed offline: ${result.replayedSteps}`);
    console.log(`Diff summary: ${diff.summary}`);
    for (const sd of diff.stepDiffs) {
      if (sd.status !== 'identical') {
        console.log(`  * step #${sd.stepIndex} (${sd.status}): ${sd.changes.join('; ')}`);
      }
    }

    if (outPath) {
      writeFileSync(outPath, JSON.stringify(result.trace, null, 2), 'utf8');
      console.log(`Saved forked trace to ${outPath}`);
    }
    return 0;
  }

  const replayResult = replayer.replayOffline(trace);
  console.log(`Replayed trace ${trace.traceId} offline (0 live calls)`);
  console.log(`Steps: ${replayResult.totalSteps}, Total Cost: ${replayResult.totalCost.toFixed(4)}, Parity OK: ${replayResult.parityOk}`);
  for (const s of replayResult.steps) {
    console.log(`  #${s.stepIndex} [${s.mode.toUpperCase()}] ${s.toolName} -> ${s.decision} (parity=${s.parityVerified})`);
  }
  if (outPath) {
    writeFileSync(outPath, JSON.stringify(replayResult.trace, null, 2), 'utf8');
    console.log(`Saved replayed trace to ${outPath}`);
  }
  return replayResult.parityOk ? 0 : 1;
}

export async function runCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    printUsage();
    return 0;
  }
  const { positional, flags } = parseFlags(rest);
  if (flags['help']) {
    printUsage();
    return 0;
  }

  switch (command) {
    case 'verify':
      return cmdVerify(positional, flags);
    case 'inspect':
      return cmdInspect(positional);
    case 'replay':
      return cmdReplay(positional, flags);
    default:
      console.error(`Unknown command: "${command}"`);
      printUsage();
      return 2;
  }
}

// Execute when run directly as CLI binary
const isMain =
  typeof process !== 'undefined' &&
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('cli.js') ||
    process.argv[1].endsWith('cli\\index.ts') ||
    process.argv[1].endsWith('cli/index.ts'));

if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}
