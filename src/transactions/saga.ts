import type {
  ExecutionReceipt,
  ExecutionResult,
  ToolExecutionContext,
  ToolGuardErrorCode,
} from '../types.js';
import { ToolGuardError } from '../types.js';
import { generateId } from '../utils/crypto.js';

export interface CompensationRetryPolicy {
  /** Number of retry attempts after initial compensation failure. Default: 2. */
  maxRetries?: number;
  /** Base backoff delay in ms (doubles each retry). Default: 25. */
  backoffMs?: number;
}

export interface TransactionOptions {
  transactionId?: string;
  compensationRetry?: CompensationRetryPolicy;
  /** If true, throw ToolGuardError on rollback instead of returning `{ ok: false }`. Default: false. */
  throwOnRollback?: boolean;
}

export interface TransactionStepRecord {
  stepIndex: number;
  toolName: string;
  input: unknown;
  output?: unknown;
  ok: boolean;
  compensated: boolean;
  idempotencyKey?: string;
  receipt: ExecutionReceipt;
}

export interface CompensationStepReport {
  stepIndex: number;
  toolName: string;
  status: 'compensated' | 'failed' | 'skipped_no_compensator';
  attempts: number;
  compensationOutput?: unknown;
  error?: string;
  receipt?: ExecutionReceipt;
}

export interface CompensationReport {
  attempted: number;
  succeeded: number;
  failed: number;
  skippedNoCompensator: number;
  completeRollback: boolean;
  entries: CompensationStepReport[];
}

export interface TransactionResult<T = unknown> {
  ok: boolean;
  transactionId: string;
  value?: T;
  steps: TransactionStepRecord[];
  rolledBack: boolean;
  compensation?: CompensationReport;
  error?: {
    code: ToolGuardErrorCode;
    message: string;
    failedStepIndex?: number;
    failedToolName?: string;
    cause?: unknown;
  };
}

export interface SagaExecutorBridge {
  getTool(name: string): import('../types.js').ToolDefinition<any, any, any> | undefined;
  executeTool<TOutput = unknown>(
    toolName: string,
    input: unknown,
    ctx: ToolExecutionContext,
  ): Promise<ExecutionResult<TOutput>>;
  recordCompensationReceipt(params: {
    sessionId: string;
    actor: string;
    toolName: string;
    input: unknown;
    output?: unknown;
    hasOutput: boolean;
    decision: 'compensated' | 'compensation_failed';
    durationMs: number;
    transactionId: string;
    error?: string;
  }): Promise<ExecutionReceipt>;
}

export interface TransactionContext {
  readonly transactionId: string;
  call<TOutput = unknown>(
    toolName: string,
    input: unknown,
    options?: {
      idempotencyKey?: string;
      approvalToken?: string;
      metadata?: Record<string, unknown>;
    },
  ): Promise<TOutput>;
  /** Execute a tool call and get the full ExecutionResult without auto-throwing (still triggers rollback if ok=false unless allowFailure is true). */
  callDetailed<TOutput = unknown>(
    toolName: string,
    input: unknown,
    options?: {
      idempotencyKey?: string;
      approvalToken?: string;
      metadata?: Record<string, unknown>;
    },
  ): Promise<ExecutionResult<TOutput>>;
  readonly steps: readonly TransactionStepRecord[];
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class TransactionManager {
  private readonly bridge: SagaExecutorBridge;

  constructor(bridge: SagaExecutorBridge) {
    this.bridge = bridge;
  }

  async run<T>(
    baseCtx: ToolExecutionContext,
    fn: (tx: TransactionContext) => Promise<T>,
    options?: TransactionOptions,
  ): Promise<TransactionResult<T>> {
    const transactionId = options?.transactionId ?? generateId('tx');
    const maxRetries = options?.compensationRetry?.maxRetries ?? 2;
    const backoffMs = options?.compensationRetry?.backoffMs ?? 25;

    const steps: TransactionStepRecord[] = [];
    const compensableSteps: Array<{
      stepIndex: number;
      toolName: string;
      input: unknown;
      output: unknown;
      ctx: ToolExecutionContext;
    }> = [];
    const idempotencyCache = new Map<string, ExecutionResult<unknown>>();

    let failedStepIndex: number | undefined;
    let failedToolName: string | undefined;

    const tx: TransactionContext = {
      transactionId,
      get steps(): readonly TransactionStepRecord[] {
        return steps;
      },
      callDetailed: async <TOutput = unknown>(
        toolName: string,
        input: unknown,
        callOpts?: {
          idempotencyKey?: string;
          approvalToken?: string;
          metadata?: Record<string, unknown>;
        },
      ): Promise<ExecutionResult<TOutput>> => {
        if (callOpts?.idempotencyKey && idempotencyCache.has(callOpts.idempotencyKey)) {
          return idempotencyCache.get(callOpts.idempotencyKey) as ExecutionResult<TOutput>;
        }

        const stepCtx: ToolExecutionContext = {
          ...baseCtx,
          transactionId,
          ...(callOpts?.idempotencyKey !== undefined
            ? { idempotencyKey: callOpts.idempotencyKey }
            : {}),
          ...(callOpts?.approvalToken !== undefined
            ? { approvalToken: callOpts.approvalToken }
            : {}),
          ...(callOpts?.metadata !== undefined
            ? { metadata: { ...baseCtx.metadata, ...callOpts.metadata } }
            : {}),
        };

        const stepIndex = steps.length;
        const result = await this.bridge.executeTool<TOutput>(toolName, input, stepCtx);

        const stepRec: TransactionStepRecord = {
          stepIndex,
          toolName,
          input,
          ...(result.output !== undefined ? { output: result.output } : {}),
          ok: result.ok,
          compensated: false,
          ...(callOpts?.idempotencyKey !== undefined
            ? { idempotencyKey: callOpts.idempotencyKey }
            : {}),
          receipt: result.receipt,
        };
        steps.push(stepRec);

        if (result.ok) {
          if (callOpts?.idempotencyKey) {
            idempotencyCache.set(callOpts.idempotencyKey, result);
          }
          compensableSteps.push({
            stepIndex,
            toolName,
            input,
            output: result.output,
            ctx: stepCtx,
          });
          return result;
        }

        // If a postcondition failed AFTER execute() already ran and produced output,
        // that step's side effect occurred, so include it for compensation as well.
        if (result.error?.code === 'POSTCONDITION_FAILED' && result.output !== undefined) {
          compensableSteps.push({
            stepIndex,
            toolName,
            input,
            output: result.output,
            ctx: stepCtx,
          });
        }

        failedStepIndex = stepIndex;
        failedToolName = toolName;

        throw new ToolGuardError(
          result.error?.code ?? 'EXECUTION_ERROR',
          result.error?.message ?? `Step ${stepIndex} ("${toolName}") failed`,
          {
            ...(result.error?.counterexamples !== undefined
              ? { counterexamples: result.error.counterexamples }
              : {}),
            receipt: result.receipt,
            ...(result.error?.cause !== undefined ? { cause: result.error.cause } : {}),
          },
        );
      },
      call: async <TOutput = unknown>(
        toolName: string,
        input: unknown,
        callOpts?: {
          idempotencyKey?: string;
          approvalToken?: string;
          metadata?: Record<string, unknown>;
        },
      ): Promise<TOutput> => {
        const res = await tx.callDetailed<TOutput>(toolName, input, callOpts);
        return res.output as TOutput;
      },
    };

    try {
      const value = await fn(tx);
      return {
        ok: true,
        transactionId,
        value,
        steps,
        rolledBack: false,
      };
    } catch (err) {
      // Trigger automatic reverse-order compensation for all completed steps
      const report = await this.compensateReverse(
        compensableSteps,
        steps,
        transactionId,
        maxRetries,
        backoffMs,
      );

      const errorCode: ToolGuardErrorCode = !report.completeRollback
        ? 'COMPENSATION_FAILED'
        : err instanceof ToolGuardError
          ? err.code
          : 'TRANSACTION_ROLLED_BACK';
      const errorMessage = err instanceof Error ? err.message : String(err);

      const txResult: TransactionResult<T> = {
        ok: false,
        transactionId,
        steps,
        rolledBack: true,
        compensation: report,
        error: {
          code: errorCode,
          message: errorMessage,
          ...(failedStepIndex !== undefined ? { failedStepIndex } : {}),
          ...(failedToolName !== undefined ? { failedToolName } : {}),
          cause: err,
        },
      };

      if (options?.throwOnRollback) {
        throw new ToolGuardError(errorCode, errorMessage, {
          ...(err instanceof ToolGuardError ? { counterexamples: err.counterexamples } : {}),
          cause: txResult,
        });
      }

      return txResult;
    }
  }

  private async compensateReverse(
    compensableSteps: Array<{
      stepIndex: number;
      toolName: string;
      input: unknown;
      output: unknown;
      ctx: ToolExecutionContext;
    }>,
    allSteps: TransactionStepRecord[],
    transactionId: string,
    maxRetries: number,
    backoffMs: number,
  ): Promise<CompensationReport> {
    const entries: CompensationStepReport[] = [];
    let attempted = 0;
    let succeeded = 0;
    let failed = 0;
    let skippedNoCompensator = 0;

    // Reverse order: N-1 ... 0
    for (let i = compensableSteps.length - 1; i >= 0; i--) {
      const step = compensableSteps[i];
      if (!step) continue;

      const tool = this.bridge.getTool(step.toolName);
      if (!tool || typeof tool.compensate !== 'function') {
        skippedNoCompensator += 1;
        entries.push({
          stepIndex: step.stepIndex,
          toolName: step.toolName,
          status: 'skipped_no_compensator',
          attempts: 0,
        });
        continue;
      }

      attempted += 1;
      let attempts = 0;
      let lastError: string | undefined;
      let compOutput: unknown;
      let compOk = false;
      const start = Date.now();

      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        attempts += 1;
        try {
          compOutput = await tool.compensate(step.input, step.output, step.ctx);
          compOk = true;
          break;
        } catch (err) {
          lastError = err instanceof Error ? err.message : String(err);
          if (attempt < maxRetries && backoffMs > 0) {
            await sleep(backoffMs * Math.pow(2, attempt));
          }
        }
      }

      const durationMs = Date.now() - start;
      const receipt = await this.bridge.recordCompensationReceipt({
        sessionId: step.ctx.sessionId,
        actor: step.ctx.actor,
        toolName: `${step.toolName}:compensate`,
        input: { originalInput: step.input, originalOutput: step.output },
        ...(compOk ? { output: compOutput, hasOutput: true } : { hasOutput: false }),
        decision: compOk ? 'compensated' : 'compensation_failed',
        durationMs,
        transactionId,
        ...(lastError !== undefined && !compOk ? { error: lastError } : {}),
      });

      const stepRecord = allSteps[step.stepIndex];
      if (compOk) {
        succeeded += 1;
        if (stepRecord) {
          stepRecord.compensated = true;
        }
        entries.push({
          stepIndex: step.stepIndex,
          toolName: step.toolName,
          status: 'compensated',
          attempts,
          ...(compOutput !== undefined ? { compensationOutput: compOutput } : {}),
          receipt,
        });
      } else {
        failed += 1;
        entries.push({
          stepIndex: step.stepIndex,
          toolName: step.toolName,
          status: 'failed',
          attempts,
          ...(lastError !== undefined ? { error: lastError } : {}),
          receipt,
        });
      }
    }

    return {
      attempted,
      succeeded,
      failed,
      skippedNoCompensator,
      completeRollback: failed === 0,
      entries,
    };
  }
}
