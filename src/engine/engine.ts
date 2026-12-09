import {
  verifyInputSchema,
  verifyOutputSchema,
  verifyPostconditions,
  verifyPreconditions,
  verifyToolCapabilities,
} from '../contracts/verifier.js';
import {
  BlastRadiusFirewall,
  type BlastRadiusFirewallConfig,
  type FirewallSessionSnapshot,
} from '../firewall/firewall.js';
import {
  ReceiptLedger,
  verifyReceiptChain,
  type ChainVerificationResult,
} from '../receipts/ledger.js';
import type { ReceiptStore } from '../receipts/store.js';
import { TraceRecorder, type ToolTrace } from '../replay/recorder.js';
import {
  ApprovalGate,
  evaluateDiffPolicy,
  finalizeStateDiff,
} from '../sandbox/diff-policy.js';
import {
  TransactionManager,
  type TransactionContext,
  type TransactionOptions,
  type TransactionResult,
} from '../transactions/saga.js';
import type {
  AnyToolDefinition,
  ApprovalHandler,
  Counterexample,
  DiffPolicy,
  ExecutionReceipt,
  ExecutionResult,
  JSONSchema,
  ReceiptDecision,
  RuleCheckResult,
  SigningConfig,
  StateDiff,
  ToolDefinition,
  ToolExecutionContext,
  ToolGuardErrorCode,
} from '../types.js';
import { hashValue } from '../utils/crypto.js';
import { extractJsonSchema } from '../utils/validator.js';

export interface ToolEngineConfig {
  /** Signing config for execution receipts (HMAC-SHA256 or Ed25519). */
  signing: SigningConfig;
  /** Optional separate HMAC secret for capability & approval tokens (defaults to signing.secret). */
  tokenSecret?: string | Buffer;
  /** Require a cryptographically signed capability token on every tool call. Default: false. */
  requireSignedCapabilityToken?: boolean;
  /** Persistent or in-memory receipt store. Defaults to InMemoryReceiptStore. */
  receiptStore?: ReceiptStore;
  /** Blast-radius & budget firewall configuration. */
  firewall?: BlastRadiusFirewallConfig;
  /** Default diff policy applied to any tool with dryRun (tool.diffPolicy overrides). */
  defaultDiffPolicy?: DiffPolicy;
  /** Human-in-the-loop approval callback for sandbox escalations. */
  onApprovalRequired?: ApprovalHandler;
  /** Timeout in ms for human approval callbacks. Default: 60000. */
  approvalTimeoutMs?: number;
  /** Enable automatic trace recording per session. Default: true. */
  recordTraces?: boolean;
  /** Initial list of tools to register. */
  tools?: AnyToolDefinition[];
}

export class ToolEngine {
  private readonly tools = new Map<string, ToolDefinition<any, any, any>>();
  private readonly signing: SigningConfig;
  private readonly tokenSecret: string | Buffer;
  private readonly requireSignedCapabilityToken: boolean;
  public readonly ledger: ReceiptLedger;
  public readonly firewall: BlastRadiusFirewall;
  private readonly defaultDiffPolicy: DiffPolicy | undefined;
  private readonly approvalGate: ApprovalGate;
  private readonly recordTraces: boolean;
  private readonly recorders = new Map<string, TraceRecorder>();
  private readonly transactionManager: TransactionManager;

  constructor(config: ToolEngineConfig) {
    this.signing = config.signing;
    this.tokenSecret = config.tokenSecret ?? config.signing.secret;
    this.requireSignedCapabilityToken = config.requireSignedCapabilityToken ?? false;
    this.ledger = new ReceiptLedger({
      signing: config.signing,
      ...(config.receiptStore !== undefined ? { store: config.receiptStore } : {}),
    });
    this.firewall = new BlastRadiusFirewall(config.firewall);
    this.defaultDiffPolicy = config.defaultDiffPolicy;
    this.approvalGate = new ApprovalGate({
      secret: this.tokenSecret,
      ...(config.onApprovalRequired !== undefined
        ? { onApprovalRequired: config.onApprovalRequired }
        : {}),
      ...(config.approvalTimeoutMs !== undefined
        ? { timeoutMs: config.approvalTimeoutMs }
        : {}),
    });
    this.recordTraces = config.recordTraces ?? true;

    this.transactionManager = new TransactionManager({
      getTool: (name) => this.tools.get(name),
      executeTool: (name, input, ctx) => this.execute(name, input, ctx),
      recordCompensationReceipt: async (params) => {
        const receipt = await this.ledger.append({
          sessionId: params.sessionId,
          actor: params.actor,
          toolName: params.toolName,
          input: params.input,
          ...(params.hasOutput ? { output: params.output, hasOutput: true } : { hasOutput: false }),
          decision: params.decision,
          rulesChecked: [
            {
              rule: 'saga:compensation',
              phase: 'postcondition',
              passed: params.decision === 'compensated',
              ...(params.error !== undefined ? { message: params.error } : {}),
            },
          ],
          cost: 0,
          durationMs: params.durationMs,
          transactionId: params.transactionId,
          ...(params.error !== undefined ? { error: params.error } : {}),
        });

        if (this.recordTraces) {
          this.getOrCreateRecorder(params.sessionId).record({
            timestamp: receipt.timestamp,
            toolName: params.toolName,
            actor: params.actor,
            input: params.input,
            decision: params.decision,
            ...(params.hasOutput ? { output: params.output } : {}),
            ...(params.error !== undefined
              ? {
                  error: {
                    code: 'COMPENSATION_FAILED',
                    message: params.error,
                  },
                }
              : {}),
            cost: 0,
            durationMs: params.durationMs,
            transactionId: params.transactionId,
            isCompensation: true,
            firewallSnapshot: this.firewall.getSessionStats(params.sessionId),
            receipt,
          });
        }
        return receipt;
      },
    });

    if (config.tools) {
      for (const tool of config.tools) {
        this.registerTool(tool as ToolDefinition<any, any, any>);
      }
    }
  }

  registerTool<TInput, TOutput, TMeta extends Record<string, unknown>>(
    tool: ToolDefinition<TInput, TOutput, TMeta>,
  ): this {
    if (this.tools.has(tool.name)) {
      throw new Error(`Tool "${tool.name}" is already registered`);
    }
    this.tools.set(tool.name, tool as ToolDefinition<any, any, any>);
    return this;
  }

  getTool(name: string): ToolDefinition<any, any, any> | undefined {
    return this.tools.get(name);
  }

  listTools(): Array<{
    name: string;
    description: string;
    mutating: boolean;
    requiredScopes: string[];
    jsonSchema: JSONSchema;
  }> {
    return Array.from(this.tools.values()).map((tool) => ({
      name: tool.name,
      description: tool.description,
      mutating: tool.mutating ?? true,
      requiredScopes: tool.requiredScopes ?? [],
      jsonSchema:
        tool.jsonSchema ??
        extractJsonSchema(tool.inputSchema) ?? {
          type: 'object',
          properties: {},
          additionalProperties: true,
        },
    }));
  }

  private getOrCreateRecorder(sessionId: string): TraceRecorder {
    let rec = this.recorders.get(sessionId);
    if (!rec) {
      rec = new TraceRecorder({ sessionId });
      this.recorders.set(sessionId, rec);
    }
    return rec;
  }

  getTrace(sessionId: string): ToolTrace {
    return this.getOrCreateRecorder(sessionId).getTrace();
  }

  saveTrace(sessionId: string, filePath: string): void {
    this.getOrCreateRecorder(sessionId).saveToFile(filePath);
  }

  async getReceipts(): Promise<ExecutionReceipt[]> {
    return this.ledger.list();
  }

  async verifyReceipts(): Promise<ChainVerificationResult> {
    const receipts = await this.ledger.list();
    return verifyReceiptChain(receipts, this.signing);
  }

  getFirewallStats(sessionId: string): FirewallSessionSnapshot {
    return this.firewall.getSessionStats(sessionId);
  }

  /**
   * Execute a multi-tool agent turn inside an ACID-style Saga transaction.
   * Any failure automatically rolls back prior steps in strict reverse order.
   */
  async transaction<T>(
    ctx: ToolExecutionContext,
    fn: (tx: TransactionContext) => Promise<T>,
    options?: TransactionOptions,
  ): Promise<TransactionResult<T>> {
    return this.transactionManager.run(ctx, fn, options);
  }

  /**
   * Execute a single registered tool through the full 9-stage fail-closed verification pipeline:
   * 1. Registry lookup
   * 2. Input schema validation
   * 3. Capabilities & signed token verification
   * 4. Pre-condition business invariants
   * 5. Atomic Blast-Radius Firewall reservation
   * 6. Shadow dryRun + Diff Policy + Cryptographically bound Human Approval Gate
   * 7. Tool side-effect execution
   * 8. Output schema + Post-condition verification
   * 9. Signed hash-chained receipt + Trace recording
   */
  async execute<TOutput = unknown>(
    toolName: string,
    rawInput: unknown,
    ctx: ToolExecutionContext,
  ): Promise<ExecutionResult<TOutput>> {
    const startMs = Date.now();
    const inputHash = hashValue(rawInput);
    const allChecks: RuleCheckResult[] = [];

    const finalizeFailure = async (params: {
      decision: ReceiptDecision;
      code: ToolGuardErrorCode;
      message: string;
      counterexamples?: Counterexample[];
      cause?: unknown;
      diff?: StateDiff;
      approvalId?: string;
      output?: TOutput;
      hasOutput?: boolean;
      cost?: number;
    }): Promise<ExecutionResult<TOutput>> => {
      const durationMs = Date.now() - startMs;
      const cost = params.cost ?? 0;
      const receipt = await this.ledger.append({
        sessionId: ctx.sessionId,
        actor: ctx.actor,
        toolName,
        input: rawInput,
        inputHash,
        ...(params.hasOutput ? { output: params.output, hasOutput: true } : { hasOutput: false }),
        decision: params.decision,
        rulesChecked: allChecks,
        approvalId: params.approvalId ?? null,
        cost,
        durationMs,
        ...(ctx.transactionId !== undefined ? { transactionId: ctx.transactionId } : {}),
        error: `${params.code}: ${params.message}`,
      });

      if (this.recordTraces) {
        this.getOrCreateRecorder(ctx.sessionId).record({
          timestamp: receipt.timestamp,
          toolName,
          actor: ctx.actor,
          ...(ctx.scopes !== undefined ? { scopes: ctx.scopes } : {}),
          input: rawInput,
          inputHash,
          decision: params.decision,
          ...(params.hasOutput ? { output: params.output } : {}),
          error: {
            code: params.code,
            message: params.message,
            ...(params.counterexamples && params.counterexamples.length > 0
              ? { counterexamples: params.counterexamples }
              : {}),
          },
          ...(params.diff !== undefined ? { diff: params.diff } : {}),
          ...(params.approvalId !== undefined ? { approvalId: params.approvalId } : {}),
          cost,
          durationMs,
          ...(ctx.transactionId !== undefined ? { transactionId: ctx.transactionId } : {}),
          firewallSnapshot: this.firewall.getSessionStats(ctx.sessionId),
          receipt,
        });
      }

      return {
        ok: false,
        toolName,
        decision: params.decision,
        ...(params.hasOutput ? { output: params.output } : {}),
        error: {
          code: params.code,
          message: params.message,
          ...(params.counterexamples && params.counterexamples.length > 0
            ? { counterexamples: params.counterexamples }
            : {}),
          ...(params.cause !== undefined ? { cause: params.cause } : {}),
        },
        ...(params.diff !== undefined ? { diff: params.diff } : {}),
        ...(params.approvalId !== undefined ? { approvalId: params.approvalId } : {}),
        cost,
        durationMs,
        receipt,
      };
    };

    // Stage 1: Registry lookup
    const tool = this.tools.get(toolName);
    if (!tool) {
      const ce: Counterexample = {
        rule: 'registry:tool_exists',
        phase: 'schema',
        message: `Tool "${toolName}" is not registered`,
        expected: Array.from(this.tools.keys()),
        actual: toolName,
        remediationHint: `Choose from registered tools: [${Array.from(this.tools.keys()).join(', ')}].`,
      };
      allChecks.push({ rule: ce.rule, phase: 'schema', passed: false, message: ce.message, counterexample: ce });
      return finalizeFailure({
        decision: 'denied',
        code: 'TOOL_NOT_FOUND',
        message: ce.message,
        counterexamples: [ce],
      });
    }

    // Stage 2: Input schema validation
    const schemaRes = await verifyInputSchema(tool, rawInput);
    allChecks.push(...schemaRes.checks);
    if (!schemaRes.ok) {
      return finalizeFailure({
        decision: 'denied',
        code: 'SCHEMA_VALIDATION_FAILED',
        message: schemaRes.counterexamples.map((c) => c.message).join('; '),
        counterexamples: schemaRes.counterexamples,
      });
    }
    const validatedInput = schemaRes.value;

    // Stage 3: Capabilities & signed capability tokens
    const capRes = verifyToolCapabilities(tool, validatedInput, ctx, {
      capabilitySecret: this.tokenSecret,
      requireSignedToken: this.requireSignedCapabilityToken,
    });
    allChecks.push(...capRes.checks);
    if (!capRes.ok) {
      this.firewall.recordExternalPolicyBreach(ctx.sessionId, `capability denied on ${toolName}`);
      return finalizeFailure({
        decision: 'denied',
        code: 'CAPABILITY_DENIED',
        message: capRes.counterexamples.map((c) => c.message).join('; '),
        counterexamples: capRes.counterexamples,
      });
    }

    // Stage 4: Pre-condition business invariants
    const preRes = await verifyPreconditions(tool, validatedInput, ctx);
    allChecks.push(...preRes.checks);
    if (!preRes.ok) {
      this.firewall.recordExternalPolicyBreach(ctx.sessionId, `precondition failed on ${toolName}`);
      return finalizeFailure({
        decision: 'denied',
        code: 'PRECONDITION_FAILED',
        message: preRes.counterexamples.map((c) => c.message).join('; '),
        counterexamples: preRes.counterexamples,
      });
    }

    // Stage 5: Atomic Blast-Radius Firewall reservation
    const estimatedCost =
      typeof tool.cost === 'function' ? tool.cost(validatedInput) : (tool.cost ?? 0);
    const estimatedAffected = tool.estimateAffectedRecords
      ? tool.estimateAffectedRecords(validatedInput)
      : 0;

    const reservation = this.firewall.reserve({
      sessionId: ctx.sessionId,
      toolName,
      input: validatedInput,
      mutating: tool.mutating ?? true,
      estimatedCost,
      estimatedAffectedRecords: estimatedAffected,
      ...(ctx.now !== undefined ? { now: ctx.now } : {}),
    });
    allChecks.push(...reservation.checks);
    if (!reservation.allowed || !reservation.lease) {
      return finalizeFailure({
        decision: 'denied',
        code: reservation.errorCode ?? 'FIREWALL_MAX_CALLS',
        message: reservation.counterexamples.map((c) => c.message).join('; '),
        counterexamples: reservation.counterexamples,
      });
    }

    const lease = reservation.lease;
    let diff: StateDiff | undefined;
    let approvalId: string | undefined;

    // Stage 6: Shadow / Diff-First Sandbox & Approval Gate
    if (tool.dryRun) {
      try {
        const rawDiff = await tool.dryRun(validatedInput, ctx);
        diff = finalizeStateDiff(rawDiff);
      } catch (err) {
        lease.release('error');
        const msg = err instanceof Error ? err.message : String(err);
        return finalizeFailure({
          decision: 'error',
          code: 'EXECUTION_ERROR',
          message: `Shadow dryRun failed for "${toolName}": ${msg}`,
          cause: err,
        });
      }

      // Re-check firewall affected records using actual dryRun diff count
      const recCheck = this.firewall.checkAffectedRecordsPostDryRun(
        ctx.sessionId,
        toolName,
        diff.affectedCount,
      );
      if (!recCheck.ok && recCheck.counterexample) {
        allChecks.push({
          rule: recCheck.counterexample.rule,
          phase: 'firewall',
          passed: false,
          message: recCheck.counterexample.message,
          counterexample: recCheck.counterexample,
        });
        lease.release('denied');
        return finalizeFailure({
          decision: 'denied',
          code: 'FIREWALL_AFFECTED_RECORDS_EXCEEDED',
          message: recCheck.counterexample.message,
          counterexamples: [recCheck.counterexample],
          diff,
        });
      }

      const effectiveDiffPolicy = tool.diffPolicy ?? this.defaultDiffPolicy;
      if (effectiveDiffPolicy) {
        const evalRes = await evaluateDiffPolicy(diff, effectiveDiffPolicy, ctx);
        allChecks.push(...evalRes.checks);
        if (evalRes.action === 'deny') {
          lease.release('denied');
          return finalizeFailure({
            decision: 'denied',
            code: 'SANDBOX_DIFF_DENIED',
            message: evalRes.reason ?? 'Sandbox diff policy denied execution',
            counterexamples: evalRes.counterexamples,
            diff,
          });
        }
        if (evalRes.action === 'require_approval') {
          const apprRes = await this.approvalGate.resolveApproval({
            sessionId: ctx.sessionId,
            actor: ctx.actor,
            toolName,
            input: validatedInput,
            inputHash,
            diff,
            reason: evalRes.reason ?? 'Diff crossed approval threshold',
            ...(ctx.approvalToken !== undefined ? { preIssuedToken: ctx.approvalToken } : {}),
            ...(ctx.now !== undefined ? { now: ctx.now } : {}),
          });

          if (!apprRes.approved) {
            const ce = apprRes.counterexample;
            if (ce) {
              allChecks.push({
                rule: ce.rule,
                phase: 'sandbox',
                passed: false,
                message: ce.message,
                counterexample: ce,
              });
            }
            lease.release('denied');
            return finalizeFailure({
              decision: 'denied',
              code: apprRes.errorCode ?? 'APPROVAL_DENIED',
              message: ce?.message ?? 'Human approval denied',
              ...(ce ? { counterexamples: [ce] } : {}),
              diff,
            });
          }

          approvalId = apprRes.approvalId;
          allChecks.push({
            rule: 'sandbox:human_approval',
            phase: 'sandbox',
            passed: true,
            message: `Approved (${approvalId ?? 'granted'})`,
          });
        }
      }
    }

    // Stage 7: Execute tool side effect
    let output: TOutput;
    try {
      output = (await tool.execute(validatedInput, ctx)) as TOutput;
    } catch (err) {
      lease.release('error');
      const msg = err instanceof Error ? err.message : String(err);
      return finalizeFailure({
        decision: 'error',
        code: 'EXECUTION_ERROR',
        message: `Tool "${toolName}" threw error: ${msg}`,
        cause: err,
        ...(diff !== undefined ? { diff } : {}),
        ...(approvalId !== undefined ? { approvalId } : {}),
      });
    }

    // Stage 8: Output schema + Post-conditions
    const outSchemaRes = await verifyOutputSchema(tool, output);
    allChecks.push(...outSchemaRes.checks);
    const postRes = await verifyPostconditions(tool, validatedInput, output, ctx);
    allChecks.push(...postRes.checks);

    if (!outSchemaRes.ok || !postRes.ok) {
      const combinedCe = [...outSchemaRes.counterexamples, ...postRes.counterexamples];
      lease.release('error');
      return finalizeFailure({
        decision: 'error',
        code: 'POSTCONDITION_FAILED',
        message: combinedCe.map((c) => c.message).join('; '),
        counterexamples: combinedCe,
        ...(diff !== undefined ? { diff } : {}),
        ...(approvalId !== undefined ? { approvalId } : {}),
        output,
        hasOutput: true,
      });
    }

    // Stage 9: Finalize lease, append signed receipt, record trace
    const actualCost =
      typeof tool.cost === 'function' ? tool.cost(validatedInput, output) : (tool.cost ?? 0);
    lease.commit(actualCost, diff?.affectedCount);

    const durationMs = Date.now() - startMs;
    const receipt = await this.ledger.append({
      sessionId: ctx.sessionId,
      actor: ctx.actor,
      toolName,
      input: validatedInput,
      inputHash,
      output,
      hasOutput: true,
      decision: 'allowed',
      rulesChecked: allChecks,
      approvalId: approvalId ?? null,
      cost: actualCost,
      durationMs,
      ...(ctx.transactionId !== undefined ? { transactionId: ctx.transactionId } : {}),
    });

    if (this.recordTraces) {
      this.getOrCreateRecorder(ctx.sessionId).record({
        timestamp: receipt.timestamp,
        toolName,
        actor: ctx.actor,
        ...(ctx.scopes !== undefined ? { scopes: ctx.scopes } : {}),
        input: validatedInput,
        inputHash,
        decision: 'allowed',
        output,
        ...(diff !== undefined ? { diff } : {}),
        ...(approvalId !== undefined ? { approvalId } : {}),
        cost: actualCost,
        durationMs,
        ...(ctx.transactionId !== undefined ? { transactionId: ctx.transactionId } : {}),
        firewallSnapshot: this.firewall.getSessionStats(ctx.sessionId),
        receipt,
      });
    }

    return {
      ok: true,
      toolName,
      decision: 'allowed',
      output,
      ...(diff !== undefined ? { diff } : {}),
      ...(approvalId !== undefined ? { approvalId } : {}),
      cost: actualCost,
      durationMs,
      receipt,
    };
  }
}

export function createToolEngine(config: ToolEngineConfig): ToolEngine {
  return new ToolEngine(config);
}
