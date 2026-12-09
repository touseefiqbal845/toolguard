import { createToolEngine } from '../engine/engine.js';
import type { BlastRadiusFirewallConfig, FirewallSessionSnapshot } from '../firewall/firewall.js';
import type { ChainVerificationResult } from '../receipts/ledger.js';
import type {
  ApprovalHandler,
  DiffPolicy,
  ExecutionReceipt,
  ExecutionResult,
  InputSchema,
  MaybePromise,
  PostconditionRule,
  PreconditionRule,
  StateDiffInput,
  ToolExecutionContext,
} from '../types.js';
import { ToolGuardError } from '../types.js';
import { generateId } from '../utils/crypto.js';

export interface GuardToolOptions<
  TInput,
  TOutput,
  TMeta extends Record<string, unknown> = Record<string, unknown>,
> {
  name?: string;
  description?: string;
  signingSecret?: string | Buffer;
  mutating?: boolean;
  inputSchema?: InputSchema<TInput>;
  outputSchema?: InputSchema<TOutput>;
  requiredScopes?: string[];
  preconditions?: PreconditionRule<TInput, TMeta>[];
  postconditions?: PostconditionRule<TInput, TOutput, TMeta>[];
  cost?: number | ((input: TInput, output?: TOutput) => number);
  dryRun?: (input: TInput, ctx: ToolExecutionContext<TMeta>) => MaybePromise<StateDiffInput>;
  diffPolicy?: DiffPolicy;
  onApprovalRequired?: ApprovalHandler;
  firewall?: BlastRadiusFirewallConfig;
  defaultSessionId?: string;
  defaultActor?: string;
  defaultScopes?: string[];
}

export interface GuardedToolFunction<
  TInput,
  TOutput,
  TMeta extends Record<string, unknown> = Record<string, unknown>,
> {
  (input: TInput, ctx?: Partial<ToolExecutionContext<TMeta>>): Promise<TOutput>;
  callDetailed(
    input: TInput,
    ctx?: Partial<ToolExecutionContext<TMeta>>,
  ): Promise<ExecutionResult<TOutput>>;
  getReceipts(): Promise<ExecutionReceipt[]>;
  verifyReceipts(): Promise<ChainVerificationResult>;
  getStats(sessionId?: string): FirewallSessionSnapshot;
}

/**
 * 30-second wrapper around ANY plain TypeScript/JavaScript async function,
 * adding contracts, blast-radius firewall, shadow diff checks, and signed receipts.
 */
export function guardTool<
  TInput,
  TOutput,
  TMeta extends Record<string, unknown> = Record<string, unknown>,
>(
  fn: (input: TInput, ctx: ToolExecutionContext<TMeta>) => MaybePromise<TOutput>,
  options: GuardToolOptions<TInput, TOutput, TMeta> = {},
): GuardedToolFunction<TInput, TOutput, TMeta> {
  const toolName = options.name ?? (fn.name || 'guarded_tool');
  const secret = options.signingSecret ?? generateId('ephemeral_secret');
  const defaultSessionId = options.defaultSessionId ?? 'default-session';
  const defaultActor = options.defaultActor ?? 'default-agent';

  const engine = createToolEngine({
    signing: { secret },
    ...(options.firewall !== undefined ? { firewall: options.firewall } : {}),
    ...(options.onApprovalRequired !== undefined
      ? { onApprovalRequired: options.onApprovalRequired }
      : {}),
    tools: [
      {
        name: toolName,
        description: options.description ?? `Guarded tool ${toolName}`,
        ...(options.mutating !== undefined ? { mutating: options.mutating } : {}),
        ...(options.inputSchema !== undefined ? { inputSchema: options.inputSchema } : {}),
        ...(options.outputSchema !== undefined ? { outputSchema: options.outputSchema } : {}),
        ...(options.requiredScopes !== undefined ? { requiredScopes: options.requiredScopes } : {}),
        ...(options.preconditions !== undefined ? { preconditions: options.preconditions } : {}),
        ...(options.postconditions !== undefined ? { postconditions: options.postconditions } : {}),
        ...(options.cost !== undefined ? { cost: options.cost } : {}),
        ...(options.dryRun !== undefined ? { dryRun: options.dryRun } : {}),
        ...(options.diffPolicy !== undefined ? { diffPolicy: options.diffPolicy } : {}),
        execute: fn,
      },
    ],
  });

  const buildCtx = (partial?: Partial<ToolExecutionContext<TMeta>>): ToolExecutionContext => ({
    sessionId: partial?.sessionId ?? defaultSessionId,
    actor: partial?.actor ?? defaultActor,
    ...(partial?.scopes !== undefined
      ? { scopes: partial.scopes }
      : options.defaultScopes !== undefined
        ? { scopes: options.defaultScopes }
        : {}),
    ...(partial?.capabilityToken !== undefined ? { capabilityToken: partial.capabilityToken } : {}),
    ...(partial?.approvalToken !== undefined ? { approvalToken: partial.approvalToken } : {}),
    ...(partial?.metadata !== undefined ? { metadata: partial.metadata } : {}),
    ...(partial?.now !== undefined ? { now: partial.now } : {}),
  });

  const callDetailed = (
    input: TInput,
    ctx?: Partial<ToolExecutionContext<TMeta>>,
  ): Promise<ExecutionResult<TOutput>> => engine.execute<TOutput>(toolName, input, buildCtx(ctx));

  const wrapped = async (
    input: TInput,
    ctx?: Partial<ToolExecutionContext<TMeta>>,
  ): Promise<TOutput> => {
    const res = await callDetailed(input, ctx);
    if (!res.ok) {
      throw new ToolGuardError(
        res.error?.code ?? 'EXECUTION_ERROR',
        res.error?.message ?? `Tool "${toolName}" failed`,
        {
          ...(res.error?.counterexamples !== undefined
            ? { counterexamples: res.error.counterexamples }
            : {}),
          receipt: res.receipt,
          ...(res.error?.cause !== undefined ? { cause: res.error.cause } : {}),
        },
      );
    }
    return res.output as TOutput;
  };

  wrapped.callDetailed = callDetailed;
  wrapped.getReceipts = () => engine.getReceipts();
  wrapped.verifyReceipts = () => engine.verifyReceipts();
  wrapped.getStats = (sessionId?: string) => engine.getFirewallStats(sessionId ?? defaultSessionId);

  return wrapped;
}
