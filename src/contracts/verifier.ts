import type {
  Counterexample,
  RuleCheckResult,
  ToolDefinition,
  ToolExecutionContext,
} from '../types.js';
import { validateWithSchema } from '../utils/validator.js';
import { evaluateCapabilities } from './capabilities.js';

/**
 * Type-safe helper to define a ToolGuard tool with full inference on input/output/metadata.
 */
export function defineTool<
  TInput = unknown,
  TOutput = unknown,
  TMeta extends Record<string, unknown> = Record<string, unknown>,
>(definition: ToolDefinition<TInput, TOutput, TMeta>): ToolDefinition<TInput, TOutput, TMeta> {
  if (!definition.name || definition.name.trim().length === 0) {
    throw new Error('Tool definition requires a non-empty name');
  }
  if (typeof definition.execute !== 'function') {
    throw new Error(`Tool "${definition.name}" requires an execute() function`);
  }
  return definition;
}

export interface ContractEvaluationResult<T> {
  ok: boolean;
  value?: T;
  checks: RuleCheckResult[];
  counterexamples: Counterexample[];
}

export async function verifyInputSchema<TInput, TOutput, TMeta extends Record<string, unknown>>(
  tool: ToolDefinition<TInput, TOutput, TMeta>,
  rawInput: unknown,
): Promise<ContractEvaluationResult<TInput>> {
  if (!tool.inputSchema) {
    return {
      ok: true,
      value: rawInput as TInput,
      checks: [{ rule: 'schema:input', phase: 'schema', passed: true, message: 'No input schema configured' }],
      counterexamples: [],
    };
  }

  const res = await validateWithSchema(tool.inputSchema, rawInput);
  if (res.success) {
    return {
      ok: true,
      value: res.data as TInput,
      checks: [{ rule: 'schema:input', phase: 'schema', passed: true, message: 'Input schema valid' }],
      counterexamples: [],
    };
  }

  const counterexamples: Counterexample[] = (res.issues ?? []).map((issue) => ({
    rule: `schema:input${issue.path ? `:${issue.path}` : ''}`,
    phase: 'schema',
    message: issue.message,
    ...(issue.path ? { field: issue.path } : {}),
    ...(issue.expected !== undefined ? { expected: issue.expected } : {}),
    ...(issue.actual !== undefined ? { actual: issue.actual } : {}),
    remediationHint: issue.path
      ? `Fix field "${issue.path}": ${issue.message}.`
      : `Fix tool arguments: ${issue.message}.`,
  }));

  const checks: RuleCheckResult[] = counterexamples.map((ce) => ({
    rule: ce.rule,
    phase: 'schema',
    passed: false,
    message: ce.message,
    counterexample: ce,
  }));

  return { ok: false, checks, counterexamples };
}

export async function verifyOutputSchema<TInput, TOutput, TMeta extends Record<string, unknown>>(
  tool: ToolDefinition<TInput, TOutput, TMeta>,
  rawOutput: unknown,
): Promise<ContractEvaluationResult<TOutput>> {
  if (!tool.outputSchema) {
    return {
      ok: true,
      value: rawOutput as TOutput,
      checks: [],
      counterexamples: [],
    };
  }

  const res = await validateWithSchema(tool.outputSchema, rawOutput);
  if (res.success) {
    return {
      ok: true,
      value: res.data as TOutput,
      checks: [{ rule: 'schema:output', phase: 'postcondition', passed: true, message: 'Output schema valid' }],
      counterexamples: [],
    };
  }

  const counterexamples: Counterexample[] = (res.issues ?? []).map((issue) => ({
    rule: `schema:output${issue.path ? `:${issue.path}` : ''}`,
    phase: 'postcondition',
    message: `Tool output schema violation: ${issue.message}`,
    ...(issue.path ? { field: issue.path } : {}),
    ...(issue.expected !== undefined ? { expected: issue.expected } : {}),
    ...(issue.actual !== undefined ? { actual: issue.actual } : {}),
  }));

  const checks: RuleCheckResult[] = counterexamples.map((ce) => ({
    rule: ce.rule,
    phase: 'postcondition',
    passed: false,
    message: ce.message,
    counterexample: ce,
  }));

  return { ok: false, checks, counterexamples };
}

export function verifyToolCapabilities<TInput, TOutput, TMeta extends Record<string, unknown>>(
  tool: ToolDefinition<TInput, TOutput, TMeta>,
  input: TInput,
  ctx: ToolExecutionContext<TMeta>,
  options?: { capabilitySecret?: string | Buffer; requireSignedToken?: boolean },
): { ok: boolean; checks: RuleCheckResult[]; counterexamples: Counterexample[] } {
  return evaluateCapabilities({
    toolName: tool.name,
    requiredScopes: tool.requiredScopes ?? [],
    actor: ctx.actor,
    input,
    ...(ctx.scopes !== undefined ? { contextScopes: ctx.scopes } : {}),
    ...(ctx.capabilityToken !== undefined ? { capabilityToken: ctx.capabilityToken } : {}),
    ...(options?.capabilitySecret !== undefined ? { capabilitySecret: options.capabilitySecret } : {}),
    ...(options?.requireSignedToken !== undefined ? { requireSignedToken: options.requireSignedToken } : {}),
    ...(ctx.now !== undefined ? { now: ctx.now } : {}),
  });
}

export async function verifyPreconditions<TInput, TOutput, TMeta extends Record<string, unknown>>(
  tool: ToolDefinition<TInput, TOutput, TMeta>,
  input: TInput,
  ctx: ToolExecutionContext<TMeta>,
): Promise<{ ok: boolean; checks: RuleCheckResult[]; counterexamples: Counterexample[] }> {
  const checks: RuleCheckResult[] = [];
  const counterexamples: Counterexample[] = [];

  for (const rule of tool.preconditions ?? []) {
    try {
      const outcome = await rule.check(input, ctx);
      if (outcome === true || (typeof outcome === 'object' && outcome !== null && outcome.passed === true)) {
        checks.push({
          rule: rule.name,
          phase: 'precondition',
          passed: true,
          ...(rule.description !== undefined ? { message: rule.description } : {}),
        });
      } else if (outcome === false) {
        const ce: Counterexample = {
          rule: rule.name,
          phase: 'precondition',
          message: rule.description ?? `Precondition "${rule.name}" failed`,
          remediationHint: `Adjust input arguments so precondition "${rule.name}" is satisfied.`,
        };
        counterexamples.push(ce);
        checks.push({
          rule: rule.name,
          phase: 'precondition',
          passed: false,
          message: ce.message,
          counterexample: ce,
        });
      } else {
        const ce: Counterexample = {
          rule: rule.name,
          phase: 'precondition',
          message: outcome.message,
          ...(outcome.field !== undefined ? { field: outcome.field } : {}),
          ...(outcome.expected !== undefined ? { expected: outcome.expected } : {}),
          ...(outcome.actual !== undefined ? { actual: outcome.actual } : {}),
          ...(outcome.remediationHint !== undefined ? { remediationHint: outcome.remediationHint } : {}),
        };
        counterexamples.push(ce);
        checks.push({
          rule: rule.name,
          phase: 'precondition',
          passed: false,
          message: ce.message,
          counterexample: ce,
        });
      }
    } catch (err) {
      // Fail-closed if a precondition rule throws
      const msg = err instanceof Error ? err.message : String(err);
      const ce: Counterexample = {
        rule: rule.name,
        phase: 'precondition',
        message: `Precondition "${rule.name}" threw an error (fail-closed): ${msg}`,
      };
      counterexamples.push(ce);
      checks.push({
        rule: rule.name,
        phase: 'precondition',
        passed: false,
        message: ce.message,
        counterexample: ce,
      });
    }
  }

  return { ok: counterexamples.length === 0, checks, counterexamples };
}

export async function verifyPostconditions<TInput, TOutput, TMeta extends Record<string, unknown>>(
  tool: ToolDefinition<TInput, TOutput, TMeta>,
  input: TInput,
  output: TOutput,
  ctx: ToolExecutionContext<TMeta>,
): Promise<{ ok: boolean; checks: RuleCheckResult[]; counterexamples: Counterexample[] }> {
  const checks: RuleCheckResult[] = [];
  const counterexamples: Counterexample[] = [];

  for (const rule of tool.postconditions ?? []) {
    try {
      const outcome = await rule.check(input, output, ctx);
      if (outcome === true || (typeof outcome === 'object' && outcome !== null && outcome.passed === true)) {
        checks.push({
          rule: rule.name,
          phase: 'postcondition',
          passed: true,
          ...(rule.description !== undefined ? { message: rule.description } : {}),
        });
      } else if (outcome === false) {
        const ce: Counterexample = {
          rule: rule.name,
          phase: 'postcondition',
          message: rule.description ?? `Postcondition "${rule.name}" failed`,
        };
        counterexamples.push(ce);
        checks.push({
          rule: rule.name,
          phase: 'postcondition',
          passed: false,
          message: ce.message,
          counterexample: ce,
        });
      } else {
        const ce: Counterexample = {
          rule: rule.name,
          phase: 'postcondition',
          message: outcome.message,
          ...(outcome.field !== undefined ? { field: outcome.field } : {}),
          ...(outcome.expected !== undefined ? { expected: outcome.expected } : {}),
          ...(outcome.actual !== undefined ? { actual: outcome.actual } : {}),
          ...(outcome.remediationHint !== undefined ? { remediationHint: outcome.remediationHint } : {}),
        };
        counterexamples.push(ce);
        checks.push({
          rule: rule.name,
          phase: 'postcondition',
          passed: false,
          message: ce.message,
          counterexample: ce,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const ce: Counterexample = {
        rule: rule.name,
        phase: 'postcondition',
        message: `Postcondition "${rule.name}" threw an error (fail-closed): ${msg}`,
      };
      counterexamples.push(ce);
      checks.push({
        rule: rule.name,
        phase: 'postcondition',
        passed: false,
        message: ce.message,
        counterexample: ce,
      });
    }
  }

  return { ok: counterexamples.length === 0, checks, counterexamples };
}

/**
 * Formats Counterexamples into a crisp, structured payload ideal for feeding back to an LLM
 * so it can self-correct deterministically without hallucinating workarounds.
 */
export function formatCounterexamplesForLLM(
  toolName: string,
  code: string,
  counterexamples: Counterexample[],
): {
  blocked: true;
  tool: string;
  errorCode: string;
  summary: string;
  violations: Array<{
    rule: string;
    phase: string;
    field?: string;
    message: string;
    expected?: unknown;
    actual?: unknown;
    remediationHint?: string;
  }>;
} {
  const summary =
    counterexamples.length > 0
      ? counterexamples.map((c) => `${c.rule}: ${c.message}`).join('; ')
      : `Tool "${toolName}" was blocked (${code})`;

  return {
    blocked: true,
    tool: toolName,
    errorCode: code,
    summary,
    violations: counterexamples.map((c) => ({
      rule: c.rule,
      phase: c.phase,
      message: c.message,
      ...(c.field !== undefined ? { field: c.field } : {}),
      ...(c.expected !== undefined ? { expected: c.expected } : {}),
      ...(c.actual !== undefined ? { actual: c.actual } : {}),
      ...(c.remediationHint !== undefined ? { remediationHint: c.remediationHint } : {}),
    })),
  };
}
