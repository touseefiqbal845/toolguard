import type { CapabilityClaims, Counterexample, RuleCheckResult } from '../types.js';
import { canonicalJson } from '../utils/canonical.js';
import { generateId, hmacSha256, safeEqualHex } from '../utils/crypto.js';

export interface IssueCapabilityTokenOptions {
  actor: string;
  scopes: string[];
  allowedTools?: string[];
  argConstraints?: CapabilityClaims['argConstraints'];
  ttlMs: number;
  delegatedBy?: string;
  now?: () => number;
}

export interface VerifyCapabilityTokenResult {
  valid: boolean;
  claims?: CapabilityClaims;
  error?: string;
}

const TOKEN_PREFIX = 'tgcap_v1';

/**
 * Issue an HMAC-SHA256 signed capability token encoding actor, scopes, allowed tools,
 * argument constraints, and strict expiration timestamp.
 */
export function issueCapabilityToken(
  secret: string | Buffer,
  options: IssueCapabilityTokenOptions,
): { token: string; claims: CapabilityClaims } {
  const nowMs = (options.now ?? Date.now)();
  const claims: CapabilityClaims = {
    tokenId: generateId('cap'),
    actor: options.actor,
    scopes: Array.from(new Set(options.scopes)),
    issuedAt: nowMs,
    expiresAt: nowMs + options.ttlMs,
    ...(options.allowedTools !== undefined ? { allowedTools: Array.from(new Set(options.allowedTools)) } : {}),
    ...(options.argConstraints !== undefined ? { argConstraints: options.argConstraints } : {}),
    ...(options.delegatedBy !== undefined ? { delegatedBy: options.delegatedBy } : {}),
  };

  const payloadB64 = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
  const sig = hmacSha256(`${TOKEN_PREFIX}.${payloadB64}`, secret);
  return {
    token: `${TOKEN_PREFIX}.${payloadB64}.${sig}`,
    claims,
  };
}

/**
 * Verify cryptographic authenticity and expiry of a capability token.
 */
export function verifyCapabilityToken(
  token: string,
  secret: string | Buffer,
  now: () => number = Date.now,
): VerifyCapabilityTokenResult {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) {
    return { valid: false, error: 'Malformed capability token format' };
  }
  const payloadB64 = parts[1];
  const signature = parts[2];
  if (!payloadB64 || !signature) {
    return { valid: false, error: 'Malformed capability token segments' };
  }

  const expectedSig = hmacSha256(`${TOKEN_PREFIX}.${payloadB64}`, secret);
  if (!safeEqualHex(expectedSig, signature)) {
    return { valid: false, error: 'Invalid capability token signature' };
  }

  let claims: CapabilityClaims;
  try {
    const raw = Buffer.from(payloadB64, 'base64url').toString('utf8');
    claims = JSON.parse(raw) as CapabilityClaims;
  } catch {
    return { valid: false, error: 'Invalid capability token payload JSON' };
  }

  if (
    typeof claims.actor !== 'string' ||
    !Array.isArray(claims.scopes) ||
    typeof claims.expiresAt !== 'number'
  ) {
    return { valid: false, error: 'Incomplete capability token claims' };
  }

  if (now() > claims.expiresAt) {
    return { valid: false, error: 'Capability token has expired' };
  }

  return { valid: true, claims };
}

/**
 * Attenuate (delegate) an existing capability token with strictly narrower scopes,
 * tools, or shorter expiry. Cannot escalate privileges beyond the parent token.
 */
export function attenuateCapabilityToken(
  parentToken: string,
  secret: string | Buffer,
  options: {
    actor?: string;
    scopes?: string[];
    allowedTools?: string[];
    argConstraints?: CapabilityClaims['argConstraints'];
    ttlMs?: number;
    now?: () => number;
  },
): { token: string; claims: CapabilityClaims } {
  const nowFn = options.now ?? Date.now;
  const verified = verifyCapabilityToken(parentToken, secret, nowFn);
  if (!verified.valid || !verified.claims) {
    throw new Error(`Cannot attenuate invalid capability token: ${verified.error ?? 'unknown error'}`);
  }
  const parent = verified.claims;
  const parentScopes = new Set(parent.scopes);
  const nextScopes = options.scopes
    ? options.scopes.filter((s) => parentScopes.has(s) || parentScopes.has('*'))
    : parent.scopes;

  let nextTools = parent.allowedTools;
  if (options.allowedTools) {
    if (parent.allowedTools) {
      const allowedSet = new Set(parent.allowedTools);
      nextTools = options.allowedTools.filter((t) => allowedSet.has(t));
    } else {
      nextTools = options.allowedTools;
    }
  }

  const remainingMs = Math.max(0, parent.expiresAt - nowFn());
  const nextTtlMs = options.ttlMs !== undefined ? Math.min(options.ttlMs, remainingMs) : remainingMs;

  return issueCapabilityToken(secret, {
    actor: options.actor ?? parent.actor,
    scopes: nextScopes,
    ...(nextTools !== undefined ? { allowedTools: nextTools } : {}),
    ...(options.argConstraints !== undefined
      ? { argConstraints: { ...parent.argConstraints, ...options.argConstraints } }
      : parent.argConstraints !== undefined
        ? { argConstraints: parent.argConstraints }
        : {}),
    ttlMs: nextTtlMs,
    delegatedBy: parent.actor,
    now: nowFn,
  });
}

function getNestedValue(obj: unknown, fieldPath: string): unknown {
  if (obj === null || typeof obj !== 'object') return undefined;
  const parts = fieldPath.split('.');
  let current: unknown = obj;
  for (const part of parts) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

export function evaluateCapabilities(params: {
  toolName: string;
  requiredScopes: string[];
  actor: string;
  input: unknown;
  contextScopes?: string[];
  capabilityToken?: string;
  capabilitySecret?: string | Buffer;
  requireSignedToken?: boolean;
  now?: () => number;
}): { ok: boolean; checks: RuleCheckResult[]; counterexamples: Counterexample[] } {
  const checks: RuleCheckResult[] = [];
  const counterexamples: Counterexample[] = [];
  const nowFn = params.now ?? Date.now;

  let effectiveScopes: Set<string> = new Set(params.contextScopes ?? []);
  let verifiedClaims: CapabilityClaims | undefined;

  if (params.requireSignedToken && !params.capabilityToken) {
    const ce: Counterexample = {
      rule: 'capability:signed_token_required',
      phase: 'capability',
      message: `Tool "${params.toolName}" requires a signed capability token`,
      expected: 'valid signed capabilityToken in execution context',
      actual: 'missing',
      remediationHint: 'Request a signed capability token from the authorization service before calling this tool.',
    };
    counterexamples.push(ce);
    checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
    return { ok: false, checks, counterexamples };
  }

  if (params.capabilityToken) {
    if (!params.capabilitySecret) {
      const ce: Counterexample = {
        rule: 'capability:secret_configured',
        phase: 'capability',
        message: 'Capability token provided but engine has no capabilitySecret configured (fail-closed)',
        remediationHint: 'Configure signing/capabilitySecret on the ToolGuard engine.',
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
      return { ok: false, checks, counterexamples };
    }

    const res = verifyCapabilityToken(params.capabilityToken, params.capabilitySecret, nowFn);
    if (!res.valid || !res.claims) {
      const ce: Counterexample = {
        rule: 'capability:token_valid',
        phase: 'capability',
        message: res.error ?? 'Invalid capability token',
        remediationHint: 'Obtain a fresh, valid capability token for this actor and session.',
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
      return { ok: false, checks, counterexamples };
    }

    verifiedClaims = res.claims;

    // Actor identity check
    if (verifiedClaims.actor !== params.actor && verifiedClaims.actor !== '*') {
      const ce: Counterexample = {
        rule: 'capability:actor_match',
        phase: 'capability',
        field: 'actor',
        message: `Capability token actor "${verifiedClaims.actor}" does not match execution actor "${params.actor}"`,
        expected: verifiedClaims.actor,
        actual: params.actor,
        remediationHint: 'Invoke the tool using a token issued for the current actor.',
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
      return { ok: false, checks, counterexamples };
    }

    // Tool allowlist check
    if (
      verifiedClaims.allowedTools &&
      !verifiedClaims.allowedTools.includes(params.toolName) &&
      !verifiedClaims.allowedTools.includes('*')
    ) {
      const ce: Counterexample = {
        rule: 'capability:tool_allowed',
        phase: 'capability',
        field: 'toolName',
        message: `Capability token does not permit invoking tool "${params.toolName}"`,
        expected: verifiedClaims.allowedTools,
        actual: params.toolName,
        remediationHint: `Only tools [${verifiedClaims.allowedTools.join(', ')}] are permitted by this token.`,
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
      return { ok: false, checks, counterexamples };
    }

    // Argument constraints check
    const toolConstraints = verifiedClaims.argConstraints?.[params.toolName];
    if (toolConstraints) {
      for (const [field, constraint] of Object.entries(toolConstraints)) {
        const val = getNestedValue(params.input, field);
        if (constraint.eq !== undefined && val !== constraint.eq) {
          const ce: Counterexample = {
            rule: `capability:arg_eq:${field}`,
            phase: 'capability',
            field,
            message: `Capability constraint requires "${field}" to equal ${JSON.stringify(constraint.eq)}`,
            expected: constraint.eq,
            actual: val,
            remediationHint: `Set "${field}" to ${JSON.stringify(constraint.eq)}.`,
          };
          counterexamples.push(ce);
          checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
        }
        if (constraint.max !== undefined && (typeof val !== 'number' || val > constraint.max)) {
          const ce: Counterexample = {
            rule: `capability:arg_max:${field}`,
            phase: 'capability',
            field,
            message: `Capability constraint requires "${field}" <= ${constraint.max}`,
            expected: `<= ${constraint.max}`,
            actual: val,
            remediationHint: `Reduce "${field}" to at most ${constraint.max}.`,
          };
          counterexamples.push(ce);
          checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
        }
        if (constraint.min !== undefined && (typeof val !== 'number' || val < constraint.min)) {
          const ce: Counterexample = {
            rule: `capability:arg_min:${field}`,
            phase: 'capability',
            field,
            message: `Capability constraint requires "${field}" >= ${constraint.min}`,
            expected: `>= ${constraint.min}`,
            actual: val,
            remediationHint: `Increase "${field}" to at least ${constraint.min}.`,
          };
          counterexamples.push(ce);
          checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
        }
        if (constraint.oneOf !== undefined && !constraint.oneOf.includes(val)) {
          const ce: Counterexample = {
            rule: `capability:arg_oneOf:${field}`,
            phase: 'capability',
            field,
            message: `Capability constraint requires "${field}" to be one of ${JSON.stringify(constraint.oneOf)}`,
            expected: constraint.oneOf,
            actual: val,
            remediationHint: `Choose "${field}" from ${JSON.stringify(constraint.oneOf)}.`,
          };
          counterexamples.push(ce);
          checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
        }
      }
    }

    // Signed token scopes are authoritative when token is provided
    effectiveScopes = new Set(verifiedClaims.scopes);
    checks.push({
      rule: 'capability:token_valid',
      phase: 'capability',
      passed: counterexamples.length === 0,
      message: 'Signed capability token verified',
    });
  }

  // Required scopes check
  for (const required of params.requiredScopes) {
    const hasScope = effectiveScopes.has(required) || effectiveScopes.has('*');
    if (!hasScope) {
      const ce: Counterexample = {
        rule: `capability:scope:${required}`,
        phase: 'capability',
        field: 'scopes',
        message: `Missing required scope "${required}" to invoke "${params.toolName}"`,
        expected: required,
        actual: Array.from(effectiveScopes),
        remediationHint: `Actor "${params.actor}" lacks "${required}" permission; do not retry without elevated authorization.`,
      };
      counterexamples.push(ce);
      checks.push({ rule: ce.rule, phase: 'capability', passed: false, message: ce.message, counterexample: ce });
    } else {
      checks.push({
        rule: `capability:scope:${required}`,
        phase: 'capability',
        passed: true,
        message: `Scope "${required}" granted`,
      });
    }
  }

  return { ok: counterexamples.length === 0, checks, counterexamples };
}
