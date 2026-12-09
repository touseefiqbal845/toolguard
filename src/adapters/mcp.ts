import { formatCounterexamplesForLLM } from '../contracts/verifier.js';
import type { ToolEngine } from '../engine/engine.js';
import type { JSONSchema, ToolDefinition, ToolExecutionContext } from '../types.js';

export interface McpToolDescriptor {
  name: string;
  description: string;
  inputSchema: JSONSchema;
}

export interface McpCallToolRequest {
  name: string;
  arguments?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

export interface McpTextContent {
  type: 'text';
  text: string;
}

export interface McpCallToolResult {
  content: McpTextContent[];
  isError: boolean;
  _meta?: {
    receiptId: string;
    receiptHash: string;
    decision: string;
    cost: number;
    approvalId?: string;
    errorCode?: string;
  };
}

export interface McpAdapterOptions {
  /** Resolve execution context from incoming MCP request metadata. */
  resolveContext?: (request: McpCallToolRequest) => ToolExecutionContext;
  defaultSessionId?: string;
  defaultActor?: string;
  defaultScopes?: string[];
}

function buildContext(
  request: McpCallToolRequest,
  options?: McpAdapterOptions,
  overrides?: Partial<ToolExecutionContext>,
): ToolExecutionContext {
  if (options?.resolveContext) {
    return { ...options.resolveContext(request), ...overrides };
  }
  const meta = request._meta ?? {};
  const sessionId =
    overrides?.sessionId ??
    (typeof meta.sessionId === 'string' ? meta.sessionId : undefined) ??
    options?.defaultSessionId ??
    'mcp-session';
  const actor =
    overrides?.actor ??
    (typeof meta.actor === 'string' ? meta.actor : undefined) ??
    options?.defaultActor ??
    'mcp-client';
  const scopes =
    overrides?.scopes ??
    (Array.isArray(meta.scopes) ? (meta.scopes.filter((s): s is string => typeof s === 'string')) : undefined) ??
    options?.defaultScopes;
  const capabilityToken =
    overrides?.capabilityToken ??
    (typeof meta.capabilityToken === 'string' ? meta.capabilityToken : undefined);
  const approvalToken =
    overrides?.approvalToken ??
    (typeof meta.approvalToken === 'string' ? meta.approvalToken : undefined);

  return {
    sessionId,
    actor,
    ...(scopes !== undefined ? { scopes } : {}),
    ...(capabilityToken !== undefined ? { capabilityToken } : {}),
    ...(approvalToken !== undefined ? { approvalToken } : {}),
    ...(overrides?.metadata !== undefined ? { metadata: overrides.metadata } : {}),
  };
}

/**
 * Drop-in MCP `tools/call` handler powered by a ToolEngine.
 */
export function wrapMcpToolHandler(
  engine: ToolEngine,
  options?: McpAdapterOptions,
): (
  request: McpCallToolRequest,
  ctxOverrides?: Partial<ToolExecutionContext>,
) => Promise<McpCallToolResult> {
  return async (
    request: McpCallToolRequest,
    ctxOverrides?: Partial<ToolExecutionContext>,
  ): Promise<McpCallToolResult> => {
    const ctx = buildContext(request, options, ctxOverrides);
    const result = await engine.execute(request.name, request.arguments ?? {}, ctx);

    if (result.ok) {
      const text =
        typeof result.output === 'string' ? result.output : JSON.stringify(result.output ?? null);
      return {
        content: [{ type: 'text', text }],
        isError: false,
        _meta: {
          receiptId: result.receipt.receiptId,
          receiptHash: result.receipt.receiptHash,
          decision: result.decision,
          cost: result.cost,
          ...(result.approvalId !== undefined ? { approvalId: result.approvalId } : {}),
        },
      };
    }

    const structuredError = {
      ...formatCounterexamplesForLLM(
        result.toolName,
        result.error?.code ?? 'EXECUTION_ERROR',
        result.error?.counterexamples ?? [],
      ),
      message: result.error?.message ?? 'MCP tool execution blocked',
    };

    return {
      content: [{ type: 'text', text: JSON.stringify(structuredError, null, 2) }],
      isError: true,
      _meta: {
        receiptId: result.receipt.receiptId,
        receiptHash: result.receipt.receiptHash,
        decision: result.decision,
        cost: result.cost,
        ...(result.error?.code !== undefined ? { errorCode: result.error.code } : {}),
      },
    };
  };
}

export interface GuardedMcpRegistry {
  registerTool<TInput, TOutput, TMeta extends Record<string, unknown>>(
    tool: ToolDefinition<TInput, TOutput, TMeta>,
  ): GuardedMcpRegistry;
  listTools(): { tools: McpToolDescriptor[] };
  callTool(
    request: McpCallToolRequest,
    ctxOverrides?: Partial<ToolExecutionContext>,
  ): Promise<McpCallToolResult>;
}

/**
 * High-level guarded MCP registry exposing standard `listTools()` and `callTool()`
 * handlers ready to wire into `@modelcontextprotocol/sdk` or any custom MCP transport.
 */
export function createGuardedMcpRegistry(
  engine: ToolEngine,
  options?: McpAdapterOptions,
): GuardedMcpRegistry {
  const callHandler = wrapMcpToolHandler(engine, options);
  const registry: GuardedMcpRegistry = {
    registerTool(tool) {
      engine.registerTool(tool);
      return registry;
    },
    listTools() {
      return {
        tools: engine.listTools().map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.jsonSchema,
        })),
      };
    },
    callTool(request, ctxOverrides) {
      return callHandler(request, ctxOverrides);
    },
  };
  return registry;
}
