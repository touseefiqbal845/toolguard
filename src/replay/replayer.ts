import type { ExecutionResult, ToolExecutionContext } from '../types.js';
import { canonicalJson, deepClone } from '../utils/canonical.js';
import { generateId, hashValue } from '../utils/crypto.js';
import { TRACE_VERSION, type ToolTrace, type TraceStep } from './recorder.js';

export interface ReplayStepOutcome {
  stepIndex: number;
  toolName: string;
  mode: 'replayed' | 'overridden' | 'live';
  decision: TraceStep['decision'];
  input: unknown;
  output?: unknown;
  error?: TraceStep['error'];
  cost: number;
  parityVerified: boolean;
}

export interface ReplayResult {
  traceId: string;
  sourceTraceId: string;
  forkedFromStep?: number;
  totalSteps: number;
  liveExecutions: number;
  replayedSteps: number;
  totalCost: number;
  parityOk: boolean;
  steps: ReplayStepOutcome[];
  trace: ToolTrace;
}

export interface LiveExecutor {
  execute<TOutput = unknown>(
    toolName: string,
    input: unknown,
    ctx: ToolExecutionContext,
  ): Promise<ExecutionResult<TOutput>>;
}

export interface ForkContinuationContext {
  readonly priorSteps: readonly ReplayStepOutcome[];
  readonly sessionId: string;
  call<TOutput = unknown>(
    toolName: string,
    input: unknown,
    ctxOverrides?: Partial<ToolExecutionContext>,
  ): Promise<ExecutionResult<TOutput>>;
}

export interface ForkOptions {
  /** Replace the output of the forked step offline without invoking the live tool. */
  overrideOutput?: unknown;
  /** Replace the input of the forked step (re-executes live if liveExecutor is provided). */
  overrideInput?: unknown;
  /** Replace the forked step with a synthetic error. */
  overrideError?: {
    code: NonNullable<TraceStep['error']>['code'];
    message: string;
  };
  /** When true, re-execute steps from stepIndex onward against liveExecutor. */
  liveFromHere?: boolean;
  /** Engine/executor used when liveFromHere or continuation is provided. */
  liveExecutor?: LiveExecutor;
  /** Optional custom continuation after the forked step to verify a fix on a new branch. */
  continuation?: (ctx: ForkContinuationContext) => Promise<void>;
  /** Session ID for the forked trace (defaults to `<sessionId>-fork`). */
  forkSessionId?: string;
}

export interface StepDiff {
  stepIndex: number;
  status: 'identical' | 'modified' | 'added_in_b' | 'removed_in_b';
  toolNameA?: string;
  toolNameB?: string;
  changes: string[];
  outputA?: unknown;
  outputB?: unknown;
}

export interface TraceDiff {
  traceIdA: string;
  traceIdB: string;
  identical: boolean;
  divergedAtStep: number | null;
  costDelta: number;
  stepCountDelta: number;
  stepDiffs: StepDiff[];
  summary: string;
}

export class ReplayEngine {
  /**
   * Replays an entire recorded trace offline with ZERO live tool invocations.
   * Verifies input hash integrity for every step.
   */
  replayOffline(trace: ToolTrace): ReplayResult {
    const outcomes: ReplayStepOutcome[] = [];
    const clonedSteps: TraceStep[] = [];
    let totalCost = 0;
    let parityOk = true;

    for (const step of trace.steps) {
      const recomputedInputHash = hashValue(step.input);
      const stepParity = recomputedInputHash === step.inputHash;
      if (!stepParity) {
        parityOk = false;
      }

      totalCost += step.cost;
      outcomes.push({
        stepIndex: step.stepIndex,
        toolName: step.toolName,
        mode: 'replayed',
        decision: step.decision,
        input: deepClone(step.input),
        ...(step.output !== undefined ? { output: deepClone(step.output) } : {}),
        ...(step.error !== undefined ? { error: deepClone(step.error) } : {}),
        cost: step.cost,
        parityVerified: stepParity,
      });
      clonedSteps.push(deepClone(step));
    }

    const now = new Date().toISOString();
    const replayedTrace: ToolTrace = {
      version: TRACE_VERSION,
      traceId: generateId('replay'),
      sessionId: trace.sessionId,
      createdAt: now,
      updatedAt: now,
      parentTraceId: trace.traceId,
      steps: clonedSteps,
    };

    return {
      traceId: replayedTrace.traceId,
      sourceTraceId: trace.traceId,
      totalSteps: outcomes.length,
      liveExecutions: 0,
      replayedSteps: outcomes.length,
      totalCost,
      parityOk,
      steps: outcomes,
      trace: replayedTrace,
    };
  }

  /**
   * Time-travel fork: replays steps [0 .. stepIndex - 1] deterministically offline (zero real API calls),
   * applies overrides or switches to live execution at `stepIndex`, and returns a new branched trace.
   */
  async forkAt(trace: ToolTrace, stepIndex: number, options: ForkOptions = {}): Promise<ReplayResult> {
    if (stepIndex < 0 || stepIndex > trace.steps.length) {
      throw new Error(
        `Invalid fork stepIndex ${stepIndex}; trace has ${trace.steps.length} step(s)`,
      );
    }

    const forkTraceId = generateId('fork');
    const forkSessionId = options.forkSessionId ?? `${trace.sessionId}-fork`;
    const outcomes: ReplayStepOutcome[] = [];
    const forkedSteps: TraceStep[] = [];
    let totalCost = 0;
    let liveExecutions = 0;
    let replayedSteps = 0;
    let parityOk = true;

    // 1. Replay prefix [0 .. stepIndex - 1] strictly offline
    for (let i = 0; i < stepIndex; i++) {
      const step = trace.steps[i];
      if (!step) continue;
      const stepParity = hashValue(step.input) === step.inputHash;
      if (!stepParity) parityOk = false;

      replayedSteps += 1;
      totalCost += step.cost;
      outcomes.push({
        stepIndex: i,
        toolName: step.toolName,
        mode: 'replayed',
        decision: step.decision,
        input: deepClone(step.input),
        ...(step.output !== undefined ? { output: deepClone(step.output) } : {}),
        ...(step.error !== undefined ? { error: deepClone(step.error) } : {}),
        cost: step.cost,
        parityVerified: stepParity,
      });
      forkedSteps.push(deepClone(step));
    }

    // 2. Process stepIndex if within existing trace steps
    const targetStep = trace.steps[stepIndex];
    if (targetStep) {
      const hasOverrideOutput = Object.prototype.hasOwnProperty.call(options, 'overrideOutput');
      const effectiveInput =
        options.overrideInput !== undefined ? deepClone(options.overrideInput) : deepClone(targetStep.input);

      const overrideError = options.overrideError;
      if (hasOverrideOutput || overrideError !== undefined) {
        const overriddenStep: TraceStep = {
          ...deepClone(targetStep),
          stepIndex: forkedSteps.length,
          input: effectiveInput,
          inputHash: hashValue(effectiveInput),
          decision: overrideError !== undefined ? 'error' : 'replayed',
          overridden: true,
          ...(hasOverrideOutput ? { output: deepClone(options.overrideOutput) } : {}),
          ...(overrideError !== undefined ? { error: { code: overrideError.code, message: overrideError.message } } : {}),
        };
        if (hasOverrideOutput) {
          delete overriddenStep.error;
        } else if (overrideError !== undefined) {
          delete overriddenStep.output;
        }
        forkedSteps.push(overriddenStep);
        totalCost += overriddenStep.cost;
        outcomes.push({
          stepIndex: overriddenStep.stepIndex,
          toolName: overriddenStep.toolName,
          mode: 'overridden',
          decision: overriddenStep.decision,
          input: overriddenStep.input,
          ...(overriddenStep.output !== undefined ? { output: overriddenStep.output } : {}),
          ...(overriddenStep.error !== undefined ? { error: overriddenStep.error } : {}),
          cost: overriddenStep.cost,
          parityVerified: true,
        });
      } else if (options.liveFromHere) {
        if (!options.liveExecutor) {
          throw new Error('forkAt with liveFromHere=true requires options.liveExecutor');
        }
        const liveRes = await options.liveExecutor.execute(targetStep.toolName, effectiveInput, {
          sessionId: forkSessionId,
          actor: targetStep.actor,
          ...(targetStep.scopes !== undefined ? { scopes: targetStep.scopes } : {}),
        });
        liveExecutions += 1;
        totalCost += liveRes.cost;
        const newStep: TraceStep = {
          stepIndex: forkedSteps.length,
          timestamp: liveRes.receipt.timestamp,
          toolName: targetStep.toolName,
          actor: targetStep.actor,
          ...(targetStep.scopes !== undefined ? { scopes: targetStep.scopes } : {}),
          input: effectiveInput,
          inputHash: hashValue(effectiveInput),
          decision: liveRes.decision,
          ...(liveRes.output !== undefined ? { output: deepClone(liveRes.output) } : {}),
          ...(liveRes.error !== undefined
            ? {
                error: {
                  code: liveRes.error.code,
                  message: liveRes.error.message,
                  ...(liveRes.error.counterexamples !== undefined
                    ? { counterexamples: liveRes.error.counterexamples }
                    : {}),
                },
              }
            : {}),
          ...(liveRes.diff !== undefined ? { diff: liveRes.diff } : {}),
          ...(liveRes.approvalId !== undefined ? { approvalId: liveRes.approvalId } : {}),
          cost: liveRes.cost,
          durationMs: liveRes.durationMs,
          receipt: liveRes.receipt,
        };
        forkedSteps.push(newStep);
        outcomes.push({
          stepIndex: newStep.stepIndex,
          toolName: newStep.toolName,
          mode: 'live',
          decision: newStep.decision,
          input: newStep.input,
          ...(newStep.output !== undefined ? { output: newStep.output } : {}),
          ...(newStep.error !== undefined ? { error: newStep.error } : {}),
          cost: newStep.cost,
          parityVerified: true,
        });
      } else {
        // Keep step offline as-is (with optional input override)
        const stepCopy: TraceStep = {
          ...deepClone(targetStep),
          stepIndex: forkedSteps.length,
          input: effectiveInput,
          inputHash: hashValue(effectiveInput),
          ...(options.overrideInput !== undefined ? { overridden: true } : {}),
        };
        replayedSteps += 1;
        totalCost += stepCopy.cost;
        forkedSteps.push(stepCopy);
        outcomes.push({
          stepIndex: stepCopy.stepIndex,
          toolName: stepCopy.toolName,
          mode: options.overrideInput !== undefined ? 'overridden' : 'replayed',
          decision: stepCopy.decision,
          input: stepCopy.input,
          ...(stepCopy.output !== undefined ? { output: stepCopy.output } : {}),
          ...(stepCopy.error !== undefined ? { error: stepCopy.error } : {}),
          cost: stepCopy.cost,
          parityVerified: true,
        });
      }
    }

    // 3. Either run custom continuation OR replay/live-run remaining steps
    if (options.continuation) {
      if (!options.liveExecutor) {
        throw new Error('forkAt with continuation requires options.liveExecutor');
      }
      const executor = options.liveExecutor;
      const defaultActor = targetStep?.actor ?? trace.steps[0]?.actor ?? 'replay-actor';
      const defaultScopes = targetStep?.scopes ?? trace.steps[0]?.scopes;

      const contCtx: ForkContinuationContext = {
        get priorSteps(): readonly ReplayStepOutcome[] {
          return outcomes;
        },
        sessionId: forkSessionId,
        call: async <TOutput = unknown>(
          toolName: string,
          input: unknown,
          ctxOverrides?: Partial<ToolExecutionContext>,
        ): Promise<ExecutionResult<TOutput>> => {
          const ctx: ToolExecutionContext = {
            sessionId: forkSessionId,
            actor: defaultActor,
            ...(defaultScopes !== undefined ? { scopes: defaultScopes } : {}),
            ...ctxOverrides,
          };
          const liveRes = await executor.execute<TOutput>(toolName, input, ctx);
          liveExecutions += 1;
          totalCost += liveRes.cost;

          const newStep: TraceStep = {
            stepIndex: forkedSteps.length,
            timestamp: liveRes.receipt.timestamp,
            toolName,
            actor: ctx.actor,
            ...(ctx.scopes !== undefined ? { scopes: ctx.scopes } : {}),
            input: deepClone(input),
            inputHash: hashValue(input),
            decision: liveRes.decision,
            ...(liveRes.output !== undefined ? { output: deepClone(liveRes.output) } : {}),
            ...(liveRes.error !== undefined
              ? {
                  error: {
                    code: liveRes.error.code,
                    message: liveRes.error.message,
                    ...(liveRes.error.counterexamples !== undefined
                      ? { counterexamples: liveRes.error.counterexamples }
                      : {}),
                  },
                }
              : {}),
            ...(liveRes.diff !== undefined ? { diff: liveRes.diff } : {}),
            ...(liveRes.approvalId !== undefined ? { approvalId: liveRes.approvalId } : {}),
            cost: liveRes.cost,
            durationMs: liveRes.durationMs,
            receipt: liveRes.receipt,
          };
          forkedSteps.push(newStep);
          outcomes.push({
            stepIndex: newStep.stepIndex,
            toolName: newStep.toolName,
            mode: 'live',
            decision: newStep.decision,
            input: newStep.input,
            ...(newStep.output !== undefined ? { output: newStep.output } : {}),
            ...(newStep.error !== undefined ? { error: newStep.error } : {}),
            cost: newStep.cost,
            parityVerified: true,
          });
          return liveRes;
        },
      };
      await options.continuation(contCtx);
    } else {
      // Replay or live-execute remaining steps [stepIndex + 1 .. end]
      for (let i = stepIndex + 1; i < trace.steps.length; i++) {
        const step = trace.steps[i];
        if (!step) continue;

        if (options.liveFromHere && options.liveExecutor) {
          const liveRes = await options.liveExecutor.execute(step.toolName, step.input, {
            sessionId: forkSessionId,
            actor: step.actor,
            ...(step.scopes !== undefined ? { scopes: step.scopes } : {}),
          });
          liveExecutions += 1;
          totalCost += liveRes.cost;
          const newStep: TraceStep = {
            stepIndex: forkedSteps.length,
            timestamp: liveRes.receipt.timestamp,
            toolName: step.toolName,
            actor: step.actor,
            ...(step.scopes !== undefined ? { scopes: step.scopes } : {}),
            input: deepClone(step.input),
            inputHash: hashValue(step.input),
            decision: liveRes.decision,
            ...(liveRes.output !== undefined ? { output: deepClone(liveRes.output) } : {}),
            ...(liveRes.error !== undefined
              ? {
                  error: {
                    code: liveRes.error.code,
                    message: liveRes.error.message,
                    ...(liveRes.error.counterexamples !== undefined
                      ? { counterexamples: liveRes.error.counterexamples }
                      : {}),
                  },
                }
              : {}),
            cost: liveRes.cost,
            durationMs: liveRes.durationMs,
            receipt: liveRes.receipt,
          };
          forkedSteps.push(newStep);
          outcomes.push({
            stepIndex: newStep.stepIndex,
            toolName: newStep.toolName,
            mode: 'live',
            decision: newStep.decision,
            input: newStep.input,
            ...(newStep.output !== undefined ? { output: newStep.output } : {}),
            ...(newStep.error !== undefined ? { error: newStep.error } : {}),
            cost: newStep.cost,
            parityVerified: true,
          });
        } else {
          replayedSteps += 1;
          totalCost += step.cost;
          const stepCopy = deepClone(step);
          stepCopy.stepIndex = forkedSteps.length;
          forkedSteps.push(stepCopy);
          outcomes.push({
            stepIndex: stepCopy.stepIndex,
            toolName: stepCopy.toolName,
            mode: 'replayed',
            decision: stepCopy.decision,
            input: stepCopy.input,
            ...(stepCopy.output !== undefined ? { output: stepCopy.output } : {}),
            ...(stepCopy.error !== undefined ? { error: stepCopy.error } : {}),
            cost: stepCopy.cost,
            parityVerified: true,
          });
        }
      }
    }

    const now = new Date().toISOString();
    const forkedTrace: ToolTrace = {
      version: TRACE_VERSION,
      traceId: forkTraceId,
      sessionId: forkSessionId,
      createdAt: now,
      updatedAt: now,
      parentTraceId: trace.traceId,
      forkedFromStep: stepIndex,
      steps: forkedSteps,
    };

    return {
      traceId: forkTraceId,
      sourceTraceId: trace.traceId,
      forkedFromStep: stepIndex,
      totalSteps: outcomes.length,
      liveExecutions,
      replayedSteps,
      totalCost,
      parityOk,
      steps: outcomes,
      trace: forkedTrace,
    };
  }
}

/**
 * Compares two recorded/forked ToolTraces step-by-step and highlights divergence,
 * decision changes, output diffs, and cost delta.
 */
export function diffTraces(traceA: ToolTrace, traceB: ToolTrace): TraceDiff {
  const maxLen = Math.max(traceA.steps.length, traceB.steps.length);
  const stepDiffs: StepDiff[] = [];
  let divergedAtStep: number | null = null;

  for (let i = 0; i < maxLen; i++) {
    const a = traceA.steps[i];
    const b = traceB.steps[i];

    if (!a && b) {
      if (divergedAtStep === null) divergedAtStep = i;
      stepDiffs.push({
        stepIndex: i,
        status: 'added_in_b',
        toolNameB: b.toolName,
        changes: [`Step ${i} added in branch B: ${b.toolName} (${b.decision})`],
        ...(b.output !== undefined ? { outputB: b.output } : {}),
      });
      continue;
    }

    if (a && !b) {
      if (divergedAtStep === null) divergedAtStep = i;
      stepDiffs.push({
        stepIndex: i,
        status: 'removed_in_b',
        toolNameA: a.toolName,
        changes: [`Step ${i} removed in branch B: ${a.toolName} (${a.decision})`],
        ...(a.output !== undefined ? { outputA: a.output } : {}),
      });
      continue;
    }

    if (a && b) {
      const changes: string[] = [];
      if (a.toolName !== b.toolName) {
        changes.push(`toolName: "${a.toolName}" -> "${b.toolName}"`);
      }
      if (a.inputHash !== b.inputHash) {
        changes.push(`input changed (${a.inputHash.slice(0, 8)} -> ${b.inputHash.slice(0, 8)})`);
      }
      if (a.decision !== b.decision) {
        changes.push(`decision: "${a.decision}" -> "${b.decision}"`);
      }
      if (canonicalJson(a.output ?? null) !== canonicalJson(b.output ?? null)) {
        changes.push('output changed');
      }
      if (a.error?.code !== b.error?.code || a.error?.message !== b.error?.message) {
        changes.push(
          `error: ${a.error?.code ?? 'none'} -> ${b.error?.code ?? 'none'}`,
        );
      }
      if (a.cost !== b.cost) {
        changes.push(`cost: ${a.cost} -> ${b.cost}`);
      }

      if (changes.length > 0 && divergedAtStep === null) {
        divergedAtStep = i;
      }

      stepDiffs.push({
        stepIndex: i,
        status: changes.length === 0 ? 'identical' : 'modified',
        toolNameA: a.toolName,
        toolNameB: b.toolName,
        changes,
        ...(a.output !== undefined ? { outputA: a.output } : {}),
        ...(b.output !== undefined ? { outputB: b.output } : {}),
      });
    }
  }

  const costA = traceA.steps.reduce((acc, s) => acc + s.cost, 0);
  const costB = traceB.steps.reduce((acc, s) => acc + s.cost, 0);
  const costDelta = Number((costB - costA).toFixed(6));
  const identical = divergedAtStep === null;

  const summary = identical
    ? `Traces are identical across ${maxLen} step(s)`
    : `Traces diverged at step ${divergedAtStep} (${stepDiffs.filter((s) => s.status !== 'identical').length} differing step(s), cost delta: ${costDelta >= 0 ? '+' : ''}${costDelta})`;

  return {
    traceIdA: traceA.traceId,
    traceIdB: traceB.traceId,
    identical,
    divergedAtStep,
    costDelta,
    stepCountDelta: traceB.steps.length - traceA.steps.length,
    stepDiffs,
    summary,
  };
}
