import {
  InMemorySnapshotSandbox,
  SqlGuardAnalyzer,
  createToolEngine,
  defineTool,
} from '../src/index.js';

async function main() {
  // Part A: In-memory shadow snapshot + diff policy + human approval gate
  const sandbox = new InMemorySnapshotSandbox({
    accounts: [
      { id: 'u1', plan: 'free' },
      { id: 'u2', plan: 'free' },
      { id: 'u3', plan: 'free' },
      { id: 'u4', plan: 'free' },
    ],
  });

  const upgradeAccounts = defineTool({
    name: 'upgrade_accounts',
    description: 'Upgrade user accounts to pro plan',
    diffPolicy: {
      maxAffected: 2, // <= 2 auto-commits; > 2 pauses for human approval
      allowDestructive: false,
    },
    dryRun: async (input: { ids: string[] }) => {
      const preview = await sandbox.preview((state) => {
        for (const acc of state.accounts) {
          if (input.ids.includes(acc.id)) acc.plan = 'pro';
        }
      });
      return preview.diff;
    },
    execute: async (input: { ids: string[] }) => {
      const preview = await sandbox.preview((state) => {
        for (const acc of state.accounts) {
          if (input.ids.includes(acc.id)) acc.plan = 'pro';
        }
      });
      preview.commit();
      return { upgraded: input.ids };
    },
  });

  const engine = createToolEngine({
    signing: { secret: 'sandbox-demo-secret' },
    onApprovalRequired: async (req) => {
      console.log(`   [APPROVAL GATE] ${req.toolName}: ${req.diff.summary} (${req.reason})`);
      return { approved: true, approver: 'oncall-engineer', approvalId: 'appr_demo_42' };
    },
    tools: [upgradeAccounts],
  });

  const ctx = { sessionId: 'ops-1', actor: 'billing-agent' };
  console.log('1) Small change (1 account -> auto-commits):');
  const small = await engine.execute('upgrade_accounts', { ids: ['u1'] }, ctx);
  console.log('   ok:', small.ok, '| approvalId:', small.approvalId ?? 'none (auto-committed)');

  console.log('\n2) Bulk change (3 accounts -> triggers human approval):');
  const bulk = await engine.execute('upgrade_accounts', { ids: ['u2', 'u3', 'u4'] }, ctx);
  console.log('   ok:', bulk.ok, '| approvalId:', bulk.approvalId);

  // Part B: SqlGuardAnalyzer
  const sqlGuard = new SqlGuardAnalyzer({
    allowedTables: ['users', 'orders'],
    allowDdl: false,
    allowDelete: false,
    requireWhereOnMutations: true,
  });

  console.log('\n3) SQL Guard checks:');
  console.log('   Safe UPDATE:', sqlGuard.analyze('UPDATE users SET plan = \'pro\' WHERE id = $1', 1).safe);
  const dangerous = sqlGuard.analyze('SELECT * FROM users; DROP TABLE users');
  console.log('   Injection safe?:', dangerous.safe, '| violations:', dangerous.violations.map((v) => v.rule));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
