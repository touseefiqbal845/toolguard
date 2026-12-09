import {
  createGuardedMcpRegistry,
  createToolEngine,
  defineTool,
  v,
} from '../src/index.js';

async function main() {
  const engine = createToolEngine({
    signing: { secret: 'mcp-demo-secret' },
    firewall: {
      maxCalls: 10,
      maxBudget: 1.0,
      loopDetection: { maxRepeats: 3 },
    },
  });

  const mcp = createGuardedMcpRegistry(engine, {
    defaultSessionId: 'mcp-client-1',
    defaultActor: 'ide-assistant',
    defaultScopes: ['tickets:read', 'tickets:create'],
  });

  mcp.registerTool(
    defineTool({
      name: 'create_ticket',
      description: 'Create a support ticket',
      requiredScopes: ['tickets:create'],
      inputSchema: v.object({
        title: v.string({ minLength: 5 }),
        priority: v.enum(['low', 'medium', 'high']),
      }),
      cost: 0.01,
      execute: ({ title, priority }) => ({
        ticketId: 'TKT-404',
        title,
        priority,
      }),
    }),
  );

  mcp.registerTool(
    defineTool({
      name: 'delete_all_tickets',
      description: 'Dangerous admin action',
      requiredScopes: ['tickets:admin'],
      execute: () => ({ wiped: true }),
    }),
  );

  console.log('Registered MCP tools:', mcp.listTools().tools.map((t) => t.name));

  const res1 = await mcp.callTool({
    name: 'create_ticket',
    arguments: { title: 'Login button broken', priority: 'high' },
  });
  console.log('\n1) Allowed MCP call:', res1);

  const res2 = await mcp.callTool({
    name: 'delete_all_tickets',
    arguments: {},
  });
  console.log('\n2) Blocked MCP call (missing admin scope):', res2);

  const verify = await engine.verifyReceipts();
  console.log(`\n3) MCP Audit Chain Valid: ${verify.valid} (${verify.count} receipts)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
