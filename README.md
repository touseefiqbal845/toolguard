# @touseef845/toolguard

**The standalone, zero-dependency, framework-agnostic Tool Execution Engine for AI agents.**

Most agent frameworks focus on prompts, memory, and workflow graphs—leaving deterministic policy enforcement, blast-radius limits, rollback, replay, and cryptographic audit logs largely DIY. `toolguard` sits between **any LLM** (OpenAI, Anthropic, Gemini, local models) or **MCP server** and your real tools, enforcing hard guarantees in code before any side effect occurs.

- **Zero runtime dependencies** (uses only standard TypeScript and Node.js built-ins)
- **Fail-closed security model** — even a prompt-injected LLM cannot bypass limits, forge approvals, or corrupt state
- **All 5 execution pillars** usable standalone or unified via `createToolEngine()`
- **Dual ESM + CJS + full TypeScript strict types** + built-in `toolguard` CLI

---

## 60-Second Quickstart

```bash
npm install @touseef845/toolguard
```

### Wrap any async function in 30 seconds (`guardTool`)

```ts
import { guardTool, v } from '@touseef845/toolguard';

const issueRefund = guardTool(
  async ({ orderId, amount }: { orderId: string; amount: number }) => {
    return { refundId: `rf_${orderId}`, amount };
  },
  {
    name: 'issue_refund',
    signingSecret: process.env.TOOLGUARD_SECRET!,
    inputSchema: v.object({
      orderId: v.string({ minLength: 4 }),
      amount: v.number({ min: 0.01 }),
    }),
    preconditions: [
      {
        name: 'max_single_refund',
        check: ({ amount }) =>
          amount <= 100
            ? true
            : {
                field: 'amount',
                message: `Refund $${amount} exceeds $100 cap`,
                expected: '<= 100',
                actual: amount,
                remediationHint: 'Reduce refund to <= $100 or escalate to a human.',
              },
      },
    ],
    cost: ({ amount }) => amount,
    firewall: {
      maxBudget: 250,
      maxCalls: 5,
      loopDetection: { maxRepeats: 3 },
    },
  },
);

await issueRefund({ orderId: 'ORD-1001', amount: 50 }); // Allowed + signed receipt
const check = await issueRefund.verifyReceipts();     // { valid: true, count: 1, errors: [] }
```

---

## Architecture Overview

Every call through `ToolEngine.execute()` passes through a deterministic 9-stage fail-closed pipeline:

```mermaid
flowchart LR
  LLM["Any LLM / Agent / MCP Client"] --> S1["1. Registry & Schema"]
  S1 --> S2["2. Capability Tokens & Scopes"]
  S2 --> S3["3. Pre-Condition Invariants"]
  S3 --> S4["4. Atomic Blast-Radius Firewall"]
  S4 --> S5["5. Shadow dryRun & Diff Policy"]
  S5 -->|"Within threshold"| S6["6. Tool execute()"]
  S5 -->|"Exceeds threshold"| Gate["Human Approval Gate (Input+Diff Bound)"]
  Gate -->|"Approved"| S6
  S6 --> S7["7. Post-Conditions & Output Schema"]
  S7 -->|"Failed in tx"| Saga["Reverse-Order Saga compensate()"]
  S7 -->|"Passed"| Ledger["8. Signed Hash-Chained Receipt + Trace"]
  S1 & S2 & S3 & S4 & S5 & Gate -->|"Blocked"| CE["Structured Counterexample -> LLM Self-Correction"]
  CE --> Ledger
```

---

## Core Modules

### 1. Contracts, Capabilities & Signed Receipts
- **Schema Validation**: Built-in zero-dep validator (`v.object`, `v.string`, `v.number`, `v.enum`, `v.array`) plus duck-typed support for **Zod** (`.safeParse`) and **Standard Schema v1** (`~standard`) without runtime dependencies.
- **Capability Tokens**: `issueCapabilityToken`, `verifyCapabilityToken`, and `attenuateCapabilityToken` (strictly non-escalating delegation) encoding actor, scopes, allowed tools, argument bounds (`eq`, `min`, `max`, `oneOf`), and expiration.
- **Pre & Post-Conditions**: Deterministic business invariants returning structured `Counterexample` payloads (`rule`, `field`, `expected`, `actual`, `remediationHint`) so LLMs self-correct instead of retrying blindly.
- **Tamper-Evident Receipts**: `ReceiptLedger` with `InMemoryReceiptStore` and file-backed `JsonLinesReceiptStore` (`.jsonl`), hash-chained (`prevHash -> receiptHash`) and signed with **HMAC-SHA256** or **Ed25519**. `verifyReceiptChain()` detects payload tampering, missing entries, reordering, or forged signatures.

### 2. Blast-Radius & Budget Firewall
Decoupled from the LLM with synchronous **atomic reservation** so parallel tool calls cannot race past caps:
- Global & per-tool `maxCalls`
- `maxBudget` & `maxCostPerCall` (static or dynamic `(input, output) => number`)
- `maxAffectedRecords` & `maxAffectedRecordsPerCall` (validated both pre-call and post-`dryRun`)
- Sliding-window `rateLimit` & `concurrencyLimit`
- **Loop Detection**: catches both exact repeats and near-duplicate/fuzzy loops (ignoring volatile keys like `timestamp`/`requestId` and comparing normalized character-bigram similarity)
- **Emergency Kill Switch / Circuit Breaker**: automatically trips after consecutive failures or policy breaches

### 3. Shadow / Diff-First Execution Sandbox
- Tools declare `dryRun(input, ctx)` returning a structured `StateDiff` (`operations`, `affectedCount`, `destructive`, `summary`, `diffHash`).
- `DiffPolicy` decides whether to auto-commit, deny, or escalate to `onApprovalRequired(request)` with configurable timeouts.
- **Anti-Bait-and-Switch Approval Binding**: `issueApprovalToken` binds every approval cryptographically to `toolName + inputHash + diffHash`. Mutating arguments or state after approval fails with `APPROVAL_BINDING_MISMATCH`.
- Ships with:
  - `InMemorySnapshotSandbox` — deep-clones structured state, computes exact create/update/delete diffs, and commits only on approval.
  - `SqlGuardAnalyzer` — strips comments/strings safely and blocks stacked queries, `DROP`/`TRUNCATE`/`ALTER`, `UPDATE`/`DELETE` without a non-tautological `WHERE`, disallowed tables, and excessive `LIMIT`s.

### 4. Transactional Tool Calling (Saga Engine)
```ts
const txResult = await engine.transaction(ctx, async (tx) => {
  await tx.call('reserve_inventory', { sku: 'GPU-4090', qty: 2 }, { idempotencyKey: 'res-1' });
  await tx.call('charge_card', { amount: 3200 });
  await tx.call('create_shipment', { address: 'INVALID' }); // Fails -> auto-rolls back charge, then inventory
});
```
- Automatic reverse-order `compensate()` execution (`step N-1 ... step 1`).
- Also compensates the failing step itself if a `postcondition` fails *after* `execute()` ran.
- Built-in idempotency keys, configurable exponential-backoff compensation retries, full `CompensationReport`, and receipt/trace logging for every rollback step.

### 5. Deterministic Replay & Time-Travel Debugger
```ts
import { ReplayEngine, diffTraces } from '@touseef845/toolguard';

const replayer = new ReplayEngine();
const offline = replayer.replayOffline(trace); // Zero live tool calls

const forked = await replayer.forkAt(trace, 0, {
  overrideOutput: { sku: 'CHAIR-1', priceUsd: 199, inStock: true },
  liveExecutor: engine,
  continuation: async (forkCtx) => {
    await forkCtx.call('place_order', { sku: 'CHAIR-1', priceUsd: 199 });
  },
});

const diff = diffTraces(trace, forked.trace);
console.log(diff.summary);
```

---

## Universal Plug-and-Play Adapters

Import from `@touseef845/toolguard` or `@touseef845/toolguard/adapters`:

### OpenAI, Anthropic & Google Gemini
```ts
import {
  toOpenAITools, handleOpenAIToolCall,
  toAnthropicTools, handleAnthropicToolUse,
  toGeminiTools, handleGeminiFunctionCall,
} from '@touseef845/toolguard/adapters';

// OpenAI
const tools = toOpenAITools(engine);
const { message } = await handleOpenAIToolCall(engine, toolCall, ctx);

// Anthropic
const anthropicTools = toAnthropicTools(engine);
const { block } = await handleAnthropicToolUse(engine, toolUseBlock, ctx);

// Google Gemini
const geminiTools = toGeminiTools(engine);
const { part } = await handleGeminiFunctionCall(engine, fnCall, ctx);
```

### MCP Server Middleware
```ts
import { createGuardedMcpRegistry } from '@touseef845/toolguard/adapters';

const mcp = createGuardedMcpRegistry(engine, {
  defaultSessionId: 'mcp-session',
  defaultActor: 'mcp-client',
  defaultScopes: ['tickets:create'],
});

// Wire directly into your MCP server's tools/list and tools/call handlers:
const toolList = mcp.listTools();
const callResult = await mcp.callTool({ name: 'create_ticket', arguments: { title: 'Bug report' } });
```

---

## CLI Usage

```bash
# Verify hash-chained HMAC-SHA256 receipts (exit 0 if valid, exit 1 with exact tampered index on failure)
npx toolguard verify ./audit/receipts.jsonl --secret "$TOOLGUARD_SECRET"

# Verify Ed25519 receipts with a public key
npx toolguard verify ./audit/receipts.jsonl --public-key ./keys/public.pem

# Inspect a recorded session trace timeline, costs, blocked rules, and rollbacks
npx toolguard inspect ./traces/session.trace.json

# Replay offline or time-travel fork a trace at step 0 with overridden tool output
npx toolguard replay ./traces/session.trace.json --fork-step 0 --override-json '{"price":19}' --out ./traces/forked.json
```

---

## Security Model

1. **Fail-Closed Defaults**: Missing secrets, invalid schemas, throwing preconditions/postconditions, missing approval handlers, and approval timeouts always block execution.
2. **Race-Free Budget Enforcement**: Firewall capacity is reserved synchronously prior to async execution; concurrent callers cannot overspend `maxBudget` or exceed `concurrencyLimit`.
3. **Cryptographic Integrity**:
   - **Receipts**: Canonical JSON + SHA-256 hash chain + HMAC-SHA256 or Ed25519 signature.
   - **Capabilities**: Timing-safe HMAC verification, strict expiry, actor binding, and non-escalating attenuation.
   - **Approvals**: Bound to `toolName + inputHash + diffHash` to eliminate TOCTOU / bait-and-switch argument swaps.
4. **Prompt-Injection Resilience**: Every invariant, firewall limit, and SQL policy is evaluated deterministically outside the LLM context.

---

## Runnable Examples

```bash
npx tsx examples/01-contracts-and-firewall.ts
npx tsx examples/02-transactional-saga.ts
npx tsx examples/03-shadow-diff-approval.ts
npx tsx examples/04-time-travel-replay.ts
npx tsx examples/05-mcp-server-wrapper.ts
```

## License

MIT
