import { describe, expect, it } from 'vitest';
import {
  ToolGuardError,
  createGuardedMcpRegistry,
  createToolEngine,
  defineTool,
  dispatchToolCall,
  guardTool,
  handleAnthropicToolUse,
  handleGeminiFunctionCall,
  handleOpenAIToolCall,
  toAnthropicTools,
  toGeminiTools,
  toOpenAITools,
  v,
} from '../src/index.js';

const SECRET = 'adapters-test-secret';

describe('Universal Adapters (guardTool, OpenAI, Anthropic, Gemini, MCP)', () => {
  it('wraps any plain function via guardTool() with contracts, firewall, and signed receipts', async () => {
    const sendEmail = guardTool(
      async (input: { to: string; subject: string }) => ({ delivered: true, to: input.to }),
      {
        name: 'send_email',
        signingSecret: SECRET,
        inputSchema: v.object({
          to: v.string({ pattern: /@/ }),
          subject: v.string({ minLength: 1 }),
        }),
        preconditions: [
          {
            name: 'corporate_domain_only',
            check: (input) =>
              input.to.endsWith('@acme.com')
                ? true
                : {
                    field: 'to',
                    message: 'External email addresses are blocked',
                    expected: '*@acme.com',
                    actual: input.to,
                  },
          },
        ],
        firewall: { maxCalls: 2, loopDetection: false },
      },
    );

    const out = await sendEmail({ to: 'alice@acme.com', subject: 'Hello' });
    expect(out).toEqual({ delivered: true, to: 'alice@acme.com' });

    await expect(sendEmail({ to: 'attacker@evil.com', subject: 'Leak' })).rejects.toThrow(
      ToolGuardError,
    );

    const receipts = await sendEmail.getReceipts();
    expect(receipts).toHaveLength(2);
    expect((await sendEmail.verifyReceipts()).valid).toBe(true);
  });

  it('exposes schemas and dispatches tool calls for OpenAI, Anthropic, Gemini, and generic LLMs', async () => {
    const calculator = defineTool({
      name: 'multiply',
      description: 'Multiply two numbers',
      inputSchema: v.object({
        a: v.number({ max: 100 }),
        b: v.number({ max: 100 }),
      }),
      execute: ({ a, b }) => ({ product: a * b }),
    });

    const engine = createToolEngine({
      signing: { secret: SECRET },
      firewall: { loopDetection: false },
      tools: [calculator],
    });
    const ctx = { sessionId: 'llm-sess', actor: 'model' };

    // OpenAI
    const openAITools = toOpenAITools(engine);
    expect(openAITools[0]?.type).toBe('function');
    expect(openAITools[0]?.function.name).toBe('multiply');

    const oaiOk = await handleOpenAIToolCall(
      engine,
      { id: 'call_1', function: { name: 'multiply', arguments: '{"a":6,"b":7}' } },
      ctx,
    );
    expect(oaiOk.message.role).toBe('tool');
    expect(JSON.parse(oaiOk.message.content).output).toEqual({ product: 42 });

    const oaiBadJson = await handleOpenAIToolCall(
      engine,
      { id: 'call_bad', function: { name: 'multiply', arguments: '{not-json' } },
      ctx,
    );
    expect(JSON.parse(oaiBadJson.message.content).blocked).toBe(true);

    // Anthropic
    const anthropicTools = toAnthropicTools(engine);
    expect(anthropicTools[0]?.input_schema.type).toBe('object');

    const anthBlocked = await handleAnthropicToolUse(
      engine,
      { type: 'tool_use', id: 'tu_1', name: 'multiply', input: { a: 500, b: 2 } },
      ctx,
    );
    expect(anthBlocked.block.is_error).toBe(true);
    expect(JSON.parse(anthBlocked.block.content).errorCode).toBe('SCHEMA_VALIDATION_FAILED');

    // Gemini
    const geminiTools = toGeminiTools(engine);
    expect(geminiTools[0]?.functionDeclarations[0]?.name).toBe('multiply');

    const gemOk = await handleGeminiFunctionCall(
      engine,
      { name: 'multiply', args: { a: 8, b: 9 } },
      ctx,
    );
    expect(gemOk.part.functionResponse.name).toBe('multiply');
    expect(gemOk.part.functionResponse.response.output).toEqual({ product: 72 });

    // Generic dispatcher
    const generic = await dispatchToolCall(
      engine,
      { name: 'multiply', arguments: { a: 3, b: 4 } },
      ctx,
    );
    expect(generic.ok).toBe(true);
  });

  it('guards an MCP server tool registry cleanly without protocol breakage', async () => {
    const engine = createToolEngine({
      signing: { secret: SECRET },
      firewall: { maxCalls: 2, loopDetection: false },
    });

    const mcp = createGuardedMcpRegistry(engine, {
      defaultSessionId: 'mcp-1',
      defaultActor: 'claude-desktop',
      defaultScopes: ['files:read'],
    });

    mcp.registerTool(
      defineTool({
        name: 'read_doc',
        description: 'Read a document',
        requiredScopes: ['files:read'],
        inputSchema: v.object({ path: v.string() }),
        execute: ({ path }) => ({ path, content: 'hello world' }),
      }),
    );

    mcp.registerTool(
      defineTool({
        name: 'delete_doc',
        description: 'Delete a document',
        requiredScopes: ['files:delete'],
        inputSchema: v.object({ path: v.string() }),
        execute: ({ path }) => ({ deleted: path }),
      }),
    );

    const listed = mcp.listTools();
    expect(listed.tools.map((t) => t.name)).toEqual(['read_doc', 'delete_doc']);

    // Allowed MCP call
    const ok = await mcp.callTool({ name: 'read_doc', arguments: { path: 'readme.md' } });
    expect(ok.isError).toBe(false);
    expect(JSON.parse(ok.content[0]!.text)).toEqual({ path: 'readme.md', content: 'hello world' });
    expect(ok._meta?.receiptId).toBeDefined();

    // Denied MCP call (missing scope)
    const denied = await mcp.callTool({ name: 'delete_doc', arguments: { path: 'readme.md' } });
    expect(denied.isError).toBe(true);
    expect(denied._meta?.errorCode).toBe('CAPABILITY_DENIED');
    expect(JSON.parse(denied.content[0]!.text).blocked).toBe(true);
  });
});
