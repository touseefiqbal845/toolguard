import { describe, expect, it } from 'vitest';
import {
  InMemorySnapshotSandbox,
  SqlGuardAnalyzer,
  createToolEngine,
  defineTool,
  hashValue,
  issueApprovalToken,
} from '../src/index.js';

const SECRET = 'sandbox-test-secret';

describe('Shadow / Diff-First Sandbox & SQL Guard', () => {
  it('auto-commits diffs within threshold and escalates diffs above threshold (approved, denied, timeout, bait-and-switch)', async () => {
    const sandbox = new InMemorySnapshotSandbox({
      users: [
        { id: 1, name: 'Alice', active: true },
        { id: 2, name: 'Bob', active: true },
        { id: 3, name: 'Carol', active: true },
        { id: 4, name: 'Dave', active: true },
      ],
    });

    const deactivateUsers = defineTool({
      name: 'deactivate_users',
      description: 'Deactivate users by IDs',
      diffPolicy: {
        maxAffected: 2, // > 2 requires human approval
        allowDestructive: false,
      },
      dryRun: async (input: { ids: number[] }) => {
        const preview = await sandbox.preview((state) => {
          for (const u of state.users) {
            if (input.ids.includes(u.id)) {
              u.active = false;
            }
          }
          return { modified: input.ids.length };
        });
        return preview.diff;
      },
      execute: async (input: { ids: number[] }) => {
        const preview = await sandbox.preview((state) => {
          for (const u of state.users) {
            if (input.ids.includes(u.id)) {
              u.active = false;
            }
          }
          return { modified: input.ids.length };
        });
        preview.commit();
        return preview.result;
      },
    });

    // 1. Auto-commit when within threshold (1 <= 2)
    let approvalCalled = false;
    const engine = createToolEngine({
      signing: { secret: SECRET },
      onApprovalRequired: async () => {
        approvalCalled = true;
        return { approved: true, approver: 'ops-lead', approvalId: 'appr_live_1' };
      },
      tools: [deactivateUsers],
    });

    const ctx = { sessionId: 'sb-1', actor: 'agent' };
    const smallRes = await engine.execute('deactivate_users', { ids: [1] }, ctx);
    expect(smallRes.ok).toBe(true);
    expect(approvalCalled).toBe(false);
    expect(sandbox.getState().users[0]?.active).toBe(false);

    // 2. Escalates when > 2 (ids [2,3,4] affects 3 users) -> human approves
    const bigRes = await engine.execute('deactivate_users', { ids: [2, 3, 4] }, ctx);
    expect(bigRes.ok).toBe(true);
    expect(approvalCalled).toBe(true);
    expect(bigRes.approvalId).toBe('appr_live_1');
    expect(bigRes.receipt.approvalId).toBe('appr_live_1');
    expect(sandbox.getState().users.every((u) => u.active === false)).toBe(true);

    // Reset state for denial, timeout, and bait-and-switch tests
    sandbox.setState({
      users: [
        { id: 1, name: 'Alice', active: true },
        { id: 2, name: 'Bob', active: true },
        { id: 3, name: 'Carol', active: true },
      ],
    });

    // 3. Human denies -> live state stays untouched!
    const denyEngine = createToolEngine({
      signing: { secret: SECRET },
      onApprovalRequired: async () => ({ approved: false, reason: 'Too many users affected' }),
      tools: [deactivateUsers],
    });
    const deniedRes = await denyEngine.execute('deactivate_users', { ids: [1, 2, 3] }, ctx);
    expect(deniedRes.ok).toBe(false);
    expect(deniedRes.error?.code).toBe('APPROVAL_DENIED');
    expect(sandbox.getState().users.every((u) => u.active === true)).toBe(true);

    // 4. Approval timeout -> fail closed
    const timeoutEngine = createToolEngine({
      signing: { secret: SECRET },
      approvalTimeoutMs: 30,
      onApprovalRequired: async () => {
        await new Promise((r) => setTimeout(r, 150));
        return { approved: true };
      },
      tools: [deactivateUsers],
    });
    const timedOut = await timeoutEngine.execute('deactivate_users', { ids: [1, 2, 3] }, ctx);
    expect(timedOut.ok).toBe(false);
    expect(timedOut.error?.code).toBe('APPROVAL_TIMEOUT');
    expect(sandbox.getState().users.every((u) => u.active === true)).toBe(true);

    // 5. Anti-bait-and-switch cryptographic approval binding!
    // Pre-issue approval for ids [1, 2, 3], then agent tries to mutate input to [1, 2, 3, 999]
    const safeInput = { ids: [1, 2, 3] };
    const safePreview = await sandbox.preview((state) => {
      for (const u of state.users) {
        if (safeInput.ids.includes(u.id)) u.active = false;
      }
    });
    const { token: boundToken } = issueApprovalToken(SECRET, {
      toolName: 'deactivate_users',
      inputHash: hashValue(safeInput),
      diffHash: safePreview.diff.diffHash,
      approver: 'sec-admin',
    });

    const baitEngine = createToolEngine({
      signing: { secret: SECRET },
      tools: [deactivateUsers],
    });

    // Bait-and-switch attempt with altered arguments -> MUST REJECT
    const baitAttempt = await baitEngine.execute(
      'deactivate_users',
      { ids: [1, 2, 3, 999] },
      { ...ctx, approvalToken: boundToken },
    );
    expect(baitAttempt.ok).toBe(false);
    expect(baitAttempt.error?.code).toBe('APPROVAL_BINDING_MISMATCH');

    // Exact matching input + diff -> SUCCEEDS without needing live callback
    const legitRes = await baitEngine.execute(
      'deactivate_users',
      safeInput,
      { ...ctx, approvalToken: boundToken },
    );
    expect(legitRes.ok).toBe(true);
    expect(legitRes.approvalId).toBeDefined();
  });

  it('blocks dangerous SQL queries and allows safe parameterized queries via SqlGuardAnalyzer', () => {
    const sqlGuard = new SqlGuardAnalyzer({
      allowedTables: ['users', 'orders'],
      blockedTables: ['credentials'],
      allowDdl: false,
      allowDelete: false,
      requireWhereOnMutations: true,
      requireLimitOnSelect: true,
      maxSelectLimit: 100,
    });

    // Safe queries
    const okSelect = sqlGuard.analyze('SELECT id, name FROM users WHERE active = true LIMIT 50');
    expect(okSelect.safe).toBe(true);
    expect(okSelect.destructive).toBe(false);

    const okUpdate = sqlGuard.analyze('UPDATE users SET active = false WHERE id = $1', 1);
    expect(okUpdate.safe).toBe(true);
    expect(okUpdate.diff.affectedCount).toBe(1);

    // DROP TABLE
    const dropRes = sqlGuard.analyze('DROP TABLE users');
    expect(dropRes.safe).toBe(false);
    expect(dropRes.destructive).toBe(true);
    expect(dropRes.violations.some((v) => v.rule.includes('no_ddl'))).toBe(true);

    // DELETE without WHERE
    const delNoWhere = sqlGuard.analyze('DELETE FROM users');
    expect(delNoWhere.safe).toBe(false);
    expect(delNoWhere.violations.some((v) => v.rule === 'sql_guard:require_where')).toBe(true);

    // UPDATE with tautological WHERE 1=1
    const tautology = sqlGuard.analyze('UPDATE users SET role = \'admin\' WHERE 1 = 1');
    expect(tautology.safe).toBe(false);
    expect(tautology.violations.some((v) => v.rule === 'sql_guard:require_where')).toBe(true);

    // Stacked SQL injection
    const stacked = sqlGuard.analyze("SELECT id FROM users LIMIT 1; DROP TABLE users --");
    expect(stacked.safe).toBe(false);
    expect(stacked.violations.some((v) => v.rule === 'sql_guard:no_stacked_queries')).toBe(true);

    // Comment-obfuscated DROP
    const obfuscated = sqlGuard.analyze('/* harmless */ DROP /* sneaky */ TABLE users');
    expect(obfuscated.safe).toBe(false);

    // Disallowed / blocked table
    const badTable = sqlGuard.analyze('SELECT * FROM credentials LIMIT 10');
    expect(badTable.safe).toBe(false);
    expect(badTable.violations.some((v) => v.rule.includes('blocked_table'))).toBe(true);

    // Missing LIMIT or excessive LIMIT
    expect(sqlGuard.analyze('SELECT id FROM users').safe).toBe(false);
    expect(sqlGuard.analyze('SELECT id FROM users LIMIT 500').safe).toBe(false);
  });
});
