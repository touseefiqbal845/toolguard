import type {
  ApprovalDecision,
  ApprovalHandler,
  ApprovalRequest,
  Counterexample,
  DiffPolicy,
  RuleCheckResult,
  StateDiff,
  StateDiffInput,
  ToolExecutionContext,
  ToolGuardErrorCode,
} from '../types.js';
import { canonicalJson } from '../utils/canonical.js';
import { generateId, hashValue, hmacSha256, safeEqualHex } from '../utils/crypto.js';

export function finalizeStateDiff(diffInput: StateDiffInput): StateDiff {
  const diffHash =
    diffInput.diffHash ??
    hashValue({
      operations: diffInput.operations,
      affectedCount: diffInput.affectedCount,
      destructive: diffInput.destructive,
      summary: diffInput.summary,
      before: diffInput.before ?? null,
      after: diffInput.after ?? null,
    });
  return {
    ...diffInput,
    diffHash,
  };
}

export interface DiffPolicyEvaluation {
  action: 'allow' | 'require_approval' | 'deny';
  reason?: string;
  checks: RuleCheckResult[];
  counterexamples: Counterexample[];
}

export async function evaluateDiffPolicy(
  diff: StateDiff,
  policy: DiffPolicy,
  ctx: ToolExecutionContext,
): Promise<DiffPolicyEvaluation> {
  const checks: RuleCheckResult[] = [];
  const counterexamples: Counterexample[] = [];
  let requiresApproval = false;
  const approvalReasons: string[] = [];

  // 1. Blocked operations (hard deny)
  if (policy.blockedOperations && policy.blockedOperations.length > 0) {
    const blockedSet = new Set(policy.blockedOperations);
    const hit = diff.operations.find((op) => blockedSet.has(op.type));
    if (hit) {
      const ce: Counterexample = {
        rule: `sandbox:blocked_operation:${hit.type}`,
        phase: 'sandbox',
        message: `Operation type "${hit.type}" on "${hit.target}" is explicitly blocked by diff policy`,
        expected: `operations not in [${policy.blockedOperations.join(', ')}]`,
        actual: hit.type,
        remediationHint: `Avoid "${hit.type}" operations; use a non-blocked alternative.`,
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'sandbox', passed: false, message: ce.message, counterexample: ce });
      return { action: 'deny', reason: ce.message, checks, counterexamples };
    }
    checks.push({ rule: 'sandbox:blocked_operations', phase: 'sandbox', passed: true });
  }

  // 2. Hard disallow destructive
  if (policy.allowDestructive === false && diff.destructive) {
    if (policy.requireApprovalOnDestructive) {
      requiresApproval = true;
      approvalReasons.push('Destructive diff requires human approval');
      checks.push({
        rule: 'sandbox:destructive_approval',
        phase: 'sandbox',
        passed: true,
        message: 'Escalated destructive change to human approval gate',
      });
    } else {
      const ce: Counterexample = {
        rule: 'sandbox:no_destructive',
        phase: 'sandbox',
        message: `Destructive change blocked by diff policy: ${diff.summary}`,
        expected: 'destructive === false',
        actual: true,
        remediationHint: 'Modify the action so it is non-destructive, or request explicit human execution.',
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'sandbox', passed: false, message: ce.message, counterexample: ce });
      return { action: 'deny', reason: ce.message, checks, counterexamples };
    }
  } else if (policy.requireApprovalOnDestructive && diff.destructive) {
    requiresApproval = true;
    approvalReasons.push(`Destructive change requires approval: ${diff.summary}`);
  }

  // 3. Affected count thresholds
  if (policy.maxAffected !== undefined && diff.affectedCount > policy.maxAffected) {
    if (policy.requireApprovalAboveAffected === undefined) {
      // If no separate approval band is specified, crossing maxAffected pauses for human approval
      // unless explicitly handled via customCheck; wait—if requireApprovalAboveAffected is set,
      // anything > maxAffected is a hard deny while (requireApprovalAboveAffected, maxAffected] asks approval.
      requiresApproval = true;
      approvalReasons.push(
        `Diff affects ${diff.affectedCount} items, exceeding auto-commit threshold of ${policy.maxAffected}`,
      );
      checks.push({
        rule: 'sandbox:max_affected',
        phase: 'sandbox',
        passed: true,
        message: `Affected count ${diff.affectedCount} > ${policy.maxAffected}; escalating for approval`,
      });
    } else {
      const ce: Counterexample = {
        rule: 'sandbox:max_affected_hard',
        phase: 'sandbox',
        message: `Diff affects ${diff.affectedCount} items, exceeding hard maximum of ${policy.maxAffected}`,
        expected: `<= ${policy.maxAffected}`,
        actual: diff.affectedCount,
        remediationHint: `Narrow scope so affectedCount <= ${policy.maxAffected}.`,
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'sandbox', passed: false, message: ce.message, counterexample: ce });
      return { action: 'deny', reason: ce.message, checks, counterexamples };
    }
  } else if (
    policy.requireApprovalAboveAffected !== undefined &&
    diff.affectedCount > policy.requireApprovalAboveAffected
  ) {
    requiresApproval = true;
    approvalReasons.push(
      `Diff affects ${diff.affectedCount} items, exceeding approval threshold of ${policy.requireApprovalAboveAffected}`,
    );
    checks.push({
      rule: 'sandbox:approval_threshold',
      phase: 'sandbox',
      passed: true,
      message: `Escalated to approval (${diff.affectedCount} > ${policy.requireApprovalAboveAffected})`,
    });
  } else {
    checks.push({ rule: 'sandbox:affected_threshold', phase: 'sandbox', passed: true });
  }

  // 4. Custom diff policy predicate
  if (policy.customCheck) {
    const custom = await policy.customCheck(diff, ctx);
    if (custom.action === 'deny') {
      const ce: Counterexample = {
        rule: 'sandbox:custom_diff_policy',
        phase: 'sandbox',
        message: custom.reason ?? 'Custom diff policy denied execution',
        ...(custom.remediationHint !== undefined ? { remediationHint: custom.remediationHint } : {}),
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'sandbox', passed: false, message: ce.message, counterexample: ce });
      return { action: 'deny', reason: ce.message, checks, counterexamples };
    }
    if (custom.action === 'require_approval') {
      requiresApproval = true;
      approvalReasons.push(custom.reason ?? 'Custom diff policy requires human approval');
    }
    checks.push({ rule: 'sandbox:custom_diff_policy', phase: 'sandbox', passed: true });
  }

  if (requiresApproval) {
    return {
      action: 'require_approval',
      reason: approvalReasons.join('; '),
      checks,
      counterexamples,
    };
  }

  return { action: 'allow', checks, counterexamples };
}

export interface ApprovalTokenClaims {
  approvalId: string;
  toolName: string;
  inputHash: string;
  diffHash: string;
  approver: string;
  issuedAt: number;
  expiresAt: number;
}

const APPROVAL_PREFIX = 'tgappr_v1';

/**
 * Cryptographically binds a human approval to the exact (toolName, inputHash, diffHash).
 * Prevents bait-and-switch attacks where an agent gets approval for safe args and then mutates args.
 */
export function issueApprovalToken(
  secret: string | Buffer,
  params: {
    approvalId?: string;
    toolName: string;
    inputHash: string;
    diffHash: string;
    approver: string;
    ttlMs?: number;
    now?: () => number;
  },
): { token: string; claims: ApprovalTokenClaims } {
  const nowMs = (params.now ?? Date.now)();
  const claims: ApprovalTokenClaims = {
    approvalId: params.approvalId ?? generateId('appr'),
    toolName: params.toolName,
    inputHash: params.inputHash,
    diffHash: params.diffHash,
    approver: params.approver,
    issuedAt: nowMs,
    expiresAt: nowMs + (params.ttlMs ?? 5 * 60 * 1000),
  };
  const payloadB64 = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
  const sig = hmacSha256(`${APPROVAL_PREFIX}.${payloadB64}`, secret);
  return {
    token: `${APPROVAL_PREFIX}.${payloadB64}.${sig}`,
    claims,
  };
}

export function verifyApprovalToken(
  token: string,
  secret: string | Buffer,
  expected: { toolName: string; inputHash: string; diffHash: string },
  now: () => number = Date.now,
): { valid: boolean; claims?: ApprovalTokenClaims; error?: string } {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== APPROVAL_PREFIX || !parts[1] || !parts[2]) {
    return { valid: false, error: 'Malformed approval token format' };
  }
  const expectedSig = hmacSha256(`${APPROVAL_PREFIX}.${parts[1]}`, secret);
  if (!safeEqualHex(expectedSig, parts[2])) {
    return { valid: false, error: 'Invalid approval token signature' };
  }
  let claims: ApprovalTokenClaims;
  try {
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as ApprovalTokenClaims;
  } catch {
    return { valid: false, error: 'Invalid approval token JSON' };
  }
  if (now() > claims.expiresAt) {
    return { valid: false, error: 'Approval token has expired' };
  }
  if (claims.toolName !== expected.toolName) {
    return {
      valid: false,
      error: `Approval token tool mismatch: bound to "${claims.toolName}", attempted "${expected.toolName}"`,
    };
  }
  if (claims.inputHash !== expected.inputHash) {
    return {
      valid: false,
      error: 'Approval token inputHash mismatch (possible argument bait-and-switch)',
    };
  }
  if (claims.diffHash !== expected.diffHash) {
    return {
      valid: false,
      error: 'Approval token diffHash mismatch (state changed since approval was granted)',
    };
  }
  return { valid: true, claims };
}

export interface ApprovalGateConfig {
  secret: string | Buffer;
  onApprovalRequired?: ApprovalHandler;
  timeoutMs?: number;
}

export interface ApprovalGateResult {
  approved: boolean;
  approvalId?: string;
  bindingToken?: string;
  errorCode?: ToolGuardErrorCode;
  counterexample?: Counterexample;
}

export class ApprovalGate {
  private readonly secret: string | Buffer;
  private readonly onApprovalRequired: ApprovalHandler | undefined;
  private readonly timeoutMs: number;

  constructor(config: ApprovalGateConfig) {
    this.secret = config.secret;
    this.onApprovalRequired = config.onApprovalRequired;
    this.timeoutMs = config.timeoutMs ?? 60_000;
  }

  async resolveApproval(params: {
    sessionId: string;
    actor: string;
    toolName: string;
    input: unknown;
    inputHash: string;
    diff: StateDiff;
    reason: string;
    preIssuedToken?: string;
    now?: () => number;
  }): Promise<ApprovalGateResult> {
    // 1. If a pre-issued approval token was provided in context, verify cryptographic binding!
    if (params.preIssuedToken) {
      const check = verifyApprovalToken(
        params.preIssuedToken,
        this.secret,
        {
          toolName: params.toolName,
          inputHash: params.inputHash,
          diffHash: params.diff.diffHash,
        },
        params.now,
      );
      if (!check.valid || !check.claims) {
        return {
          approved: false,
          errorCode: 'APPROVAL_BINDING_MISMATCH',
          counterexample: {
            rule: 'sandbox:approval_binding',
            phase: 'sandbox',
            message: check.error ?? 'Pre-issued approval token failed binding verification',
            remediationHint:
              'Request a new human approval for the exact current arguments and state diff.',
          },
        };
      }
      return {
        approved: true,
        approvalId: check.claims.approvalId,
        bindingToken: params.preIssuedToken,
      };
    }

    // 2. Otherwise require live approval handler
    if (!this.onApprovalRequired) {
      return {
        approved: false,
        errorCode: 'APPROVAL_REQUIRED_NO_HANDLER',
        counterexample: {
          rule: 'sandbox:approval_required',
          phase: 'sandbox',
          message: `Human approval required (${params.reason}), but no onApprovalRequired handler is configured`,
          remediationHint:
            'Configure an onApprovalRequired handler or supply a valid approvalToken bound to this diff.',
        },
      };
    }

    const request: ApprovalRequest = {
      requestId: generateId('areq'),
      sessionId: params.sessionId,
      actor: params.actor,
      toolName: params.toolName,
      input: params.input,
      inputHash: params.inputHash,
      diff: params.diff,
      reason: params.reason,
      requestedAt: new Date((params.now ?? Date.now)()).toISOString(),
    };

    let decision: ApprovalDecision;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Approval timed out after ${this.timeoutMs}ms`));
        }, this.timeoutMs);
      });
      decision = await Promise.race([
        Promise.resolve(this.onApprovalRequired(request)),
        timeoutPromise,
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isTimeout = msg.includes('timed out');
      return {
        approved: false,
        errorCode: isTimeout ? 'APPROVAL_TIMEOUT' : 'APPROVAL_DENIED',
        counterexample: {
          rule: isTimeout ? 'sandbox:approval_timeout' : 'sandbox:approval_error',
          phase: 'sandbox',
          message: msg,
          remediationHint: isTimeout
            ? 'Human approval timed out; do not retry automatically without user confirmation.'
            : 'Approval handler rejected the request.',
        },
      };
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }

    if (!decision.approved) {
      return {
        approved: false,
        errorCode: 'APPROVAL_DENIED',
        counterexample: {
          rule: 'sandbox:approval_denied',
          phase: 'sandbox',
          message: decision.reason ?? 'Human approver denied this tool execution',
          remediationHint:
            'Respect the human denial. Adjust the plan or ask the user how to proceed.',
        },
      };
    }

    // If handler returned a bindingToken, validate it too (catches stale/mismatched tokens)
    if (decision.bindingToken) {
      const check = verifyApprovalToken(
        decision.bindingToken,
        this.secret,
        {
          toolName: params.toolName,
          inputHash: params.inputHash,
          diffHash: params.diff.diffHash,
        },
        params.now,
      );
      if (!check.valid || !check.claims) {
        return {
          approved: false,
          errorCode: 'APPROVAL_BINDING_MISMATCH',
          counterexample: {
            rule: 'sandbox:approval_binding',
            phase: 'sandbox',
            message: check.error ?? 'Approval binding token verification failed',
            remediationHint: 'Re-issue approval bound to the current tool input and diff.',
          },
        };
      }
      return {
        approved: true,
        approvalId: check.claims.approvalId,
        bindingToken: decision.bindingToken,
      };
    }

    // Mint a cryptographic binding token for the live approval
    const approvalId = decision.approvalId ?? generateId('appr');
    const issued = issueApprovalToken(this.secret, {
      approvalId,
      toolName: params.toolName,
      inputHash: params.inputHash,
      diffHash: params.diff.diffHash,
      approver: decision.approver ?? 'human-approver',
      ...(params.now !== undefined ? { now: params.now } : {}),
    });

    return {
      approved: true,
      approvalId: issued.claims.approvalId,
      bindingToken: issued.token,
    };
  }
}
