import { formatCounterexamplesForLLM } from '../contracts/verifier.js';
import type { ToolEngine } from '../engine/engine.js';
import type { ExecutionResult, JSONSchema, ToolExecutionContext } from '../types.js';

function formatResultPayload(res: ExecutionResult): { ok: boolean; payload: unknown } {
  if (res.ok) {
    return {
      ok: true,
      payload: {
        ok: true,
        output: res.output,
        receiptId: res.receipt.receiptId,
        cost: res.cost,
      },
    };
  }
  return {
    ok: false,
    payload: {
      ...formatCounterexamplesForLLM(
        res.toolName,
        res.error?.code ?? 'EXECUTION_ERROR',
        res.error?.counterexamples ?? [],
      ),
      message: res.error?.message ?? 'Tool execution blocked',
      receiptId: res.receipt.receiptId,
    },
  };
}

function parseArguments(args: unknown): { ok: true; value: unknown } | { ok: false; error: string } {
  if (typeof args === 'string') {
    const trimmed = args.trim();
    if (!trimmed) return { ok: true, value: {} };
    try {
      return { ok: true, value: JSON.parse(trimmed) };
    } catch (err) {
      return {
        ok: false,
        error: `Invalid JSON arguments: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }
  return { ok: true, value: args ?? {} };
}

/* ===========================
 * OpenAI Function Calling
 * =========================== */

export interface OpenAIToolSchema {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: JSONSchema;
  };
}

export interface OpenAIToolCallInput {
  id: string;
  type?: 'function';
  function: {
    name: string;
    arguments: string | Record<string, unknown>;
  };
}

export interface OpenAIToolMessage {
  role: 'tool';
  tool_call_id: string;
  content: string;
}

export function toOpenAITools(engine: ToolEngine): OpenAIToolSchema[] {
  return engine.listTools().map((t) => ({
    type: 'function',
    function: {
      name: t.name,
      description: t.description,
      parameters: t.jsonSchema,
    },
  }));
}

export async function handleOpenAIToolCall(
  engine: ToolEngine,
  toolCall: OpenAIToolCallInput,
  ctx: ToolExecutionContext,
): Promise<{ message: OpenAIToolMessage; result?: ExecutionResult }> {
  const parsed = parseArguments(toolCall.function.arguments);
  if (!parsed.ok) {
    return {
      message: {
        role: 'tool',
        tool_call_id: toolCall.id,
        content: JSON.stringify({
          blocked: true,
          tool: toolCall.function.name,
          errorCode: 'SCHEMA_VALIDATION_FAILED',
          summary: parsed.error,
          remediationHint: 'Return valid JSON arguments matching the tool schema.',
        }),
      },
    };
  }

  const result = await engine.execute(toolCall.function.name, parsed.value, ctx);
  const { payload } = formatResultPayload(result);
  return {
    message: {
      role: 'tool',
      tool_call_id: toolCall.id,
      content: JSON.stringify(payload),
    },
    result,
  };
}

/* ===========================
 * Anthropic Tool Use
 * =========================== */

export interface AnthropicToolSchema {
  name: string;
  description: string;
  input_schema: JSONSchema;
}

export interface AnthropicToolUseBlock {
  type: 'tool_use';
  id: string;
  name: string;
  input: unknown;
}

export interface AnthropicToolResultBlock {
  type: 'tool_result';
  tool_use_id: string;
  is_error: boolean;
  content: string;
}

export function toAnthropicTools(engine: ToolEngine): AnthropicToolSchema[] {
  return engine.listTools().map((t) => ({
    name: t.name,
    description: t.description,
    input_schema: t.jsonSchema,
  }));
}

export async function handleAnthropicToolUse(
  engine: ToolEngine,
  block: AnthropicToolUseBlock,
  ctx: ToolExecutionContext,
): Promise<{ block: AnthropicToolResultBlock; result: ExecutionResult }> {
  const result = await engine.execute(block.name, block.input, ctx);
  const { ok, payload } = formatResultPayload(result);
  return {
    block: {
      type: 'tool_result',
      tool_use_id: block.id,
      is_error: !ok,
      content: JSON.stringify(payload),
    },
    result,
  };
}

/* ===========================
 * Google Gemini Function Calling
 * =========================== */

export interface GeminiFunctionDeclaration {
  name: string;
  description: string;
  parameters: JSONSchema;
}

export interface GeminiFunctionCallInput {
  name: string;
  args: Record<string, unknown>;
}

export interface GeminiFunctionResponsePart {
  functionResponse: {
    name: string;
    response: Record<string, unknown>;
  };
}

export function toGeminiTools(engine: ToolEngine): Array<{
  functionDeclarations: GeminiFunctionDeclaration[];
}> {
  return [
    {
      functionDeclarations: engine.listTools().map((t) => ({
        name: t.name,
        description: t.description,
        parameters: t.jsonSchema,
      })),
    },
  ];
}

export async function handleGeminiFunctionCall(
  engine: ToolEngine,
  functionCall: GeminiFunctionCallInput,
  ctx: ToolExecutionContext,
): Promise<{ part: GeminiFunctionResponsePart; result: ExecutionResult }> {
  const result = await engine.execute(functionCall.name, functionCall.args ?? {}, ctx);
  const { payload } = formatResultPayload(result);
  return {
    part: {
      functionResponse: {
        name: functionCall.name,
        response: payload as Record<string, unknown>,
      },
    },
    result,
  };
}

/* ===========================
 * Generic LLM Dispatcher
 * =========================== */

export async function dispatchToolCall(
  engine: ToolEngine,
  call: { name: string; arguments: unknown },
  ctx: ToolExecutionContext,
): Promise<{ ok: boolean; payload: unknown; result?: ExecutionResult }> {
  const parsed = parseArguments(call.arguments);
  if (!parsed.ok) {
    return {
      ok: false,
      payload: {
        blocked: true,
        tool: call.name,
        errorCode: 'SCHEMA_VALIDATION_FAILED',
        summary: parsed.error,
      },
    };
  }
  const result = await engine.execute(call.name, parsed.value, ctx);
  const formatted = formatResultPayload(result);
  return { ...formatted, result };
}
