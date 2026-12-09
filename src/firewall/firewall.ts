import type { Counterexample, RuleCheckResult, ToolGuardErrorCode } from '../types.js';
import { LoopDetector, type LoopDetectorConfig } from './loop-detector.js';

export interface RateLimitConfig {
  maxCalls: number;
  windowMs: number;
}

export interface ToolFirewallLimits {
  maxCalls?: number;
  maxCost?: number;
  maxCostPerCall?: number;
  maxAffectedRecordsPerCall?: number;
  maxAffectedRecords?: number;
  rateLimit?: RateLimitConfig;
  concurrencyLimit?: number;
}

export interface CircuitBreakerConfig {
  /** Trip kill switch after N consecutive execution/policy failures. */
  maxConsecutiveFailures?: number;
  /** Trip kill switch after N total firewall/policy breaches in a session. */
  maxPolicyBreaches?: number;
  /** When tripped, block all tools (true) or only mutating tools (false). Default: false. */
  blockAllTools?: boolean;
}

export interface BlastRadiusFirewallConfig {
  /** Global max tool invocations per session. */
  maxCalls?: number;
  /** Global max dollar/credit budget per session. */
  maxBudget?: number;
  /** Max cost for any single tool call. */
  maxCostPerCall?: number;
  /** Max records affected across the entire session. */
  maxAffectedRecords?: number;
  /** Max records affected by a single tool call. */
  maxAffectedRecordsPerCall?: number;
  /** Global session rate limit. */
  rateLimit?: RateLimitConfig;
  /** Max concurrent in-flight tool executions per session. */
  concurrencyLimit?: number;
  /** Per-tool overrides. */
  perTool?: Record<string, ToolFirewallLimits>;
  /** Loop detection settings (set to false to disable). */
  loopDetection?: LoopDetectorConfig | false;
  /** Automatic circuit breaker / kill-switch settings. */
  circuitBreaker?: CircuitBreakerConfig;
}

export interface FirewallSessionSnapshot {
  sessionId: string;
  totalCalls: number;
  totalCost: number;
  reservedCost: number;
  totalAffectedRecords: number;
  inFlight: number;
  consecutiveFailures: number;
  policyBreaches: number;
  killSwitchActive: boolean;
  killSwitchReason?: string;
  perToolCalls: Record<string, number>;
  perToolCost: Record<string, number>;
}

interface SessionState {
  totalCalls: number;
  totalCost: number;
  reservedCost: number;
  totalAffectedRecords: number;
  inFlight: number;
  callTimestamps: number[];
  consecutiveFailures: number;
  policyBreaches: number;
  killSwitchActive: boolean;
  killSwitchReason?: string;
  perToolCalls: Map<string, number>;
  perToolCost: Map<string, number>;
  perToolReservedCost: Map<string, number>;
  perToolAffectedRecords: Map<string, number>;
  perToolInFlight: Map<string, number>;
  perToolTimestamps: Map<string, number[]>;
}

export interface FirewallLease {
  readonly sessionId: string;
  readonly toolName: string;
  readonly reservedCost: number;
  commit(actualCost?: number, actualAffectedRecords?: number): void;
  release(reason?: 'error' | 'denied'): void;
}

export interface FirewallReservationResult {
  allowed: boolean;
  lease?: FirewallLease;
  errorCode?: ToolGuardErrorCode;
  checks: RuleCheckResult[];
  counterexamples: Counterexample[];
}

export class BlastRadiusFirewall {
  private readonly config: BlastRadiusFirewallConfig;
  private readonly sessions = new Map<string, SessionState>();
  private readonly loopDetector: LoopDetector | null;

  constructor(config: BlastRadiusFirewallConfig = {}) {
    this.config = config;
    this.loopDetector =
      config.loopDetection === false ? null : new LoopDetector(config.loopDetection);
  }

  private getOrCreateSession(sessionId: string): SessionState {
    let state = this.sessions.get(sessionId);
    if (!state) {
      state = {
        totalCalls: 0,
        totalCost: 0,
        reservedCost: 0,
        totalAffectedRecords: 0,
        inFlight: 0,
        callTimestamps: [],
        consecutiveFailures: 0,
        policyBreaches: 0,
        killSwitchActive: false,
        perToolCalls: new Map(),
        perToolCost: new Map(),
        perToolReservedCost: new Map(),
        perToolAffectedRecords: new Map(),
        perToolInFlight: new Map(),
        perToolTimestamps: new Map(),
      };
      this.sessions.set(sessionId, state);
    }
    return state;
  }

  /**
   * Synchronous atomic reservation of firewall capacity (calls, budget, affected records,
   * rate limits, concurrency, loop detection, and kill-switch). Because JS is single-threaded
   * and this method contains no awaits, concurrent callers can NEVER race past maxBudget or
   * concurrencyLimit.
   */
  reserve(params: {
    sessionId: string;
    toolName: string;
    input: unknown;
    mutating: boolean;
    estimatedCost: number;
    estimatedAffectedRecords?: number;
    now?: () => number;
  }): FirewallReservationResult {
    const nowMs = (params.now ?? Date.now)();
    const state = this.getOrCreateSession(params.sessionId);
    const toolLimits = this.config.perTool?.[params.toolName];
    const checks: RuleCheckResult[] = [];
    const counterexamples: Counterexample[] = [];
    const estCost = Math.max(0, params.estimatedCost);
    const estRecords = Math.max(0, params.estimatedAffectedRecords ?? 0);

    const deny = (
      errorCode: ToolGuardErrorCode,
      rule: string,
      message: string,
      expected: unknown,
      actual: unknown,
      remediationHint: string,
      recordBreach = true,
    ): FirewallReservationResult => {
      const ce: Counterexample = {
        rule,
        phase: 'firewall',
        message,
        expected,
        actual,
        remediationHint,
      };
      counterexamples.push(ce);
      checks.push({ rule, phase: 'firewall', passed: false, message, counterexample: ce });
      if (recordBreach) {
        this.recordPolicyBreach(state, `${rule}: ${message}`);
      }
      return { allowed: false, errorCode, checks, counterexamples };
    };

    // 1. Kill switch / circuit breaker check
    if (state.killSwitchActive) {
      const blockAll = this.config.circuitBreaker?.blockAllTools ?? false;
      if (blockAll || params.mutating) {
        return deny(
          'FIREWALL_KILL_SWITCH_ACTIVE',
          'firewall:kill_switch',
          `Emergency kill switch is active for session "${params.sessionId}": ${state.killSwitchReason ?? 'circuit breaker tripped'}`,
          'killSwitchActive === false',
          true,
          'Execution is halted for this session. Escalate to a human operator to review and reset the session.',
          false,
        );
      }
    }
    checks.push({ rule: 'firewall:kill_switch', phase: 'firewall', passed: true });

    // 2. Global & per-tool concurrency limit
    if (this.config.concurrencyLimit !== undefined && state.inFlight >= this.config.concurrencyLimit) {
      return deny(
        'FIREWALL_CONCURRENCY_EXCEEDED',
        'firewall:concurrency_limit',
        `Session concurrency limit reached (${state.inFlight}/${this.config.concurrencyLimit} in-flight)`,
        `< ${this.config.concurrencyLimit}`,
        state.inFlight,
        'Wait for currently running tool calls to complete before issuing additional parallel calls.',
      );
    }
    const toolInFlight = state.perToolInFlight.get(params.toolName) ?? 0;
    if (toolLimits?.concurrencyLimit !== undefined && toolInFlight >= toolLimits.concurrencyLimit) {
      return deny(
        'FIREWALL_CONCURRENCY_EXCEEDED',
        `firewall:tool_concurrency:${params.toolName}`,
        `Concurrency limit reached for "${params.toolName}" (${toolInFlight}/${toolLimits.concurrencyLimit})`,
        `< ${toolLimits.concurrencyLimit}`,
        toolInFlight,
        `Run "${params.toolName}" sequentially instead of concurrently.`,
      );
    }
    checks.push({ rule: 'firewall:concurrency', phase: 'firewall', passed: true });

    // 3. Global & per-tool maxCalls
    if (this.config.maxCalls !== undefined && state.totalCalls >= this.config.maxCalls) {
      return deny(
        'FIREWALL_MAX_CALLS',
        'firewall:max_calls',
        `Session max tool calls exceeded (${state.totalCalls}/${this.config.maxCalls})`,
        `< ${this.config.maxCalls}`,
        state.totalCalls + 1,
        'Do not invoke further tools in this session; summarize your current progress for the user.',
      );
    }
    const toolCalls = state.perToolCalls.get(params.toolName) ?? 0;
    if (toolLimits?.maxCalls !== undefined && toolCalls >= toolLimits.maxCalls) {
      return deny(
        'FIREWALL_MAX_CALLS',
        `firewall:tool_max_calls:${params.toolName}`,
        `Tool "${params.toolName}" max calls exceeded (${toolCalls}/${toolLimits.maxCalls})`,
        `< ${toolLimits.maxCalls}`,
        toolCalls + 1,
        `Stop calling "${params.toolName}"; you have reached the per-tool invocation limit.`,
      );
    }
    checks.push({ rule: 'firewall:max_calls', phase: 'firewall', passed: true });

    // 4. Rate limits (sliding window)
    if (this.config.rateLimit) {
      const cutoff = nowMs - this.config.rateLimit.windowMs;
      state.callTimestamps = state.callTimestamps.filter((ts) => ts > cutoff);
      if (state.callTimestamps.length >= this.config.rateLimit.maxCalls) {
        return deny(
          'FIREWALL_RATE_LIMITED',
          'firewall:rate_limit',
          `Session rate limit exceeded (${this.config.rateLimit.maxCalls} calls per ${this.config.rateLimit.windowMs}ms)`,
          `<= ${this.config.rateLimit.maxCalls} per ${this.config.rateLimit.windowMs}ms`,
          state.callTimestamps.length + 1,
          'Slow down tool invocations and retry after the rate-limit window elapses.',
        );
      }
    }
    if (toolLimits?.rateLimit) {
      const cutoff = nowMs - toolLimits.rateLimit.windowMs;
      const prevTs = (state.perToolTimestamps.get(params.toolName) ?? []).filter((ts) => ts > cutoff);
      state.perToolTimestamps.set(params.toolName, prevTs);
      if (prevTs.length >= toolLimits.rateLimit.maxCalls) {
        return deny(
          'FIREWALL_RATE_LIMITED',
          `firewall:tool_rate_limit:${params.toolName}`,
          `Rate limit exceeded for "${params.toolName}" (${toolLimits.rateLimit.maxCalls} calls per ${toolLimits.rateLimit.windowMs}ms)`,
          `<= ${toolLimits.rateLimit.maxCalls} per ${toolLimits.rateLimit.windowMs}ms`,
          prevTs.length + 1,
          `Wait before calling "${params.toolName}" again.`,
        );
      }
    }
    checks.push({ rule: 'firewall:rate_limit', phase: 'firewall', passed: true });

    // 5. Budget / cost checks (including reserved in-flight cost for race safety!)
    if (this.config.maxCostPerCall !== undefined && estCost > this.config.maxCostPerCall) {
      return deny(
        'FIREWALL_BUDGET_EXCEEDED',
        'firewall:max_cost_per_call',
        `Estimated call cost ${estCost} exceeds single-call cap ${this.config.maxCostPerCall}`,
        `<= ${this.config.maxCostPerCall}`,
        estCost,
        `Reduce request scope or amount so cost stays <= ${this.config.maxCostPerCall}.`,
      );
    }
    if (toolLimits?.maxCostPerCall !== undefined && estCost > toolLimits.maxCostPerCall) {
      return deny(
        'FIREWALL_BUDGET_EXCEEDED',
        `firewall:tool_max_cost_per_call:${params.toolName}`,
        `Estimated call cost ${estCost} exceeds "${params.toolName}" per-call cap ${toolLimits.maxCostPerCall}`,
        `<= ${toolLimits.maxCostPerCall}`,
        estCost,
        `Reduce request scope so cost stays <= ${toolLimits.maxCostPerCall}.`,
      );
    }
    const projectedSessionCost = state.totalCost + state.reservedCost + estCost;
    if (this.config.maxBudget !== undefined && projectedSessionCost > this.config.maxBudget + 1e-9) {
      const remaining = Math.max(0, Number((this.config.maxBudget - state.totalCost - state.reservedCost).toFixed(6)));
      return deny(
        'FIREWALL_BUDGET_EXCEEDED',
        'firewall:max_budget',
        `Session budget exceeded: projected ${projectedSessionCost.toFixed(4)} > budget ${this.config.maxBudget} (remaining: ${remaining})`,
        `<= ${this.config.maxBudget}`,
        projectedSessionCost,
        `Remaining session budget is ${remaining}. Do not exceed the budget.`,
      );
    }
    const toolUsedCost =
      (state.perToolCost.get(params.toolName) ?? 0) +
      (state.perToolReservedCost.get(params.toolName) ?? 0);
    if (toolLimits?.maxCost !== undefined && toolUsedCost + estCost > toolLimits.maxCost + 1e-9) {
      return deny(
        'FIREWALL_BUDGET_EXCEEDED',
        `firewall:tool_max_cost:${params.toolName}`,
        `Tool "${params.toolName}" budget exceeded: projected ${(toolUsedCost + estCost).toFixed(4)} > ${toolLimits.maxCost}`,
        `<= ${toolLimits.maxCost}`,
        toolUsedCost + estCost,
        `You have exhausted the budget allocated to "${params.toolName}".`,
      );
    }
    checks.push({ rule: 'firewall:budget', phase: 'firewall', passed: true });

    // 6. Affected records blast-radius check
    if (
      this.config.maxAffectedRecordsPerCall !== undefined &&
      estRecords > this.config.maxAffectedRecordsPerCall
    ) {
      return deny(
        'FIREWALL_AFFECTED_RECORDS_EXCEEDED',
        'firewall:max_affected_records_per_call',
        `Estimated affected records (${estRecords}) exceeds per-call limit (${this.config.maxAffectedRecordsPerCall})`,
        `<= ${this.config.maxAffectedRecordsPerCall}`,
        estRecords,
        `Narrow your query or batch size to affect at most ${this.config.maxAffectedRecordsPerCall} records.`,
      );
    }
    if (
      toolLimits?.maxAffectedRecordsPerCall !== undefined &&
      estRecords > toolLimits.maxAffectedRecordsPerCall
    ) {
      return deny(
        'FIREWALL_AFFECTED_RECORDS_EXCEEDED',
        `firewall:tool_max_affected_per_call:${params.toolName}`,
        `Estimated affected records (${estRecords}) exceeds "${params.toolName}" per-call limit (${toolLimits.maxAffectedRecordsPerCall})`,
        `<= ${toolLimits.maxAffectedRecordsPerCall}`,
        estRecords,
        `Limit affected records to <= ${toolLimits.maxAffectedRecordsPerCall}.`,
      );
    }
    if (
      this.config.maxAffectedRecords !== undefined &&
      state.totalAffectedRecords + estRecords > this.config.maxAffectedRecords
    ) {
      return deny(
        'FIREWALL_AFFECTED_RECORDS_EXCEEDED',
        'firewall:max_affected_records',
        `Session affected-records blast radius exceeded (${state.totalAffectedRecords + estRecords}/${this.config.maxAffectedRecords})`,
        `<= ${this.config.maxAffectedRecords}`,
        state.totalAffectedRecords + estRecords,
        'Stop modifying additional records in this session.',
      );
    }
    const toolAffected = state.perToolAffectedRecords.get(params.toolName) ?? 0;
    if (
      toolLimits?.maxAffectedRecords !== undefined &&
      toolAffected + estRecords > toolLimits.maxAffectedRecords
    ) {
      return deny(
        'FIREWALL_AFFECTED_RECORDS_EXCEEDED',
        `firewall:tool_max_affected:${params.toolName}`,
        `Tool "${params.toolName}" affected-records limit exceeded (${toolAffected + estRecords}/${toolLimits.maxAffectedRecords})`,
        `<= ${toolLimits.maxAffectedRecords}`,
        toolAffected + estRecords,
        `Stop modifying additional records via "${params.toolName}".`,
      );
    }
    checks.push({ rule: 'firewall:affected_records', phase: 'firewall', passed: true });

    // 7. Loop detection
    if (this.loopDetector) {
      const loopRes = this.loopDetector.checkAndRecord(
        params.sessionId,
        params.toolName,
        params.input,
        nowMs,
      );
      if (loopRes.isLoop) {
        return deny(
          'FIREWALL_LOOP_DETECTED',
          `firewall:loop_detection:${loopRes.matchType ?? 'exact'}`,
          loopRes.message ?? `Loop detected on tool "${params.toolName}"`,
          'distinct non-repeating tool calls',
          `${loopRes.repeatCount} repeated calls`,
          'You are repeating the same tool call. Change your strategy, inspect prior outputs, or ask the user for clarification.',
        );
      }
      checks.push({ rule: 'firewall:loop_detection', phase: 'firewall', passed: true });
    }

    // Atomically commit reservation
    state.totalCalls += 1;
    state.inFlight += 1;
    state.reservedCost += estCost;
    state.callTimestamps.push(nowMs);
    state.perToolCalls.set(params.toolName, toolCalls + 1);
    state.perToolInFlight.set(params.toolName, toolInFlight + 1);
    state.perToolReservedCost.set(
      params.toolName,
      (state.perToolReservedCost.get(params.toolName) ?? 0) + estCost,
    );
    const toolTs = state.perToolTimestamps.get(params.toolName) ?? [];
    toolTs.push(nowMs);
    state.perToolTimestamps.set(params.toolName, toolTs);

    let finalized = false;

    const lease: FirewallLease = {
      sessionId: params.sessionId,
      toolName: params.toolName,
      reservedCost: estCost,
      commit: (actualCost?: number, actualAffectedRecords?: number) => {
        if (finalized) return;
        finalized = true;
        const finalCost = Math.max(0, actualCost ?? estCost);
        const finalRecords = Math.max(0, actualAffectedRecords ?? estRecords);

        state.inFlight = Math.max(0, state.inFlight - 1);
        state.reservedCost = Math.max(0, state.reservedCost - estCost);
        state.totalCost += finalCost;
        state.totalAffectedRecords += finalRecords;
        state.consecutiveFailures = 0;

        state.perToolInFlight.set(
          params.toolName,
          Math.max(0, (state.perToolInFlight.get(params.toolName) ?? 1) - 1),
        );
        state.perToolReservedCost.set(
          params.toolName,
          Math.max(0, (state.perToolReservedCost.get(params.toolName) ?? estCost) - estCost),
        );
        state.perToolCost.set(
          params.toolName,
          (state.perToolCost.get(params.toolName) ?? 0) + finalCost,
        );
        state.perToolAffectedRecords.set(
          params.toolName,
          (state.perToolAffectedRecords.get(params.toolName) ?? 0) + finalRecords,
        );
      },
      release: (reason?: 'error' | 'denied') => {
        if (finalized) return;
        finalized = true;
        state.inFlight = Math.max(0, state.inFlight - 1);
        state.reservedCost = Math.max(0, state.reservedCost - estCost);
        state.perToolInFlight.set(
          params.toolName,
          Math.max(0, (state.perToolInFlight.get(params.toolName) ?? 1) - 1),
        );
        state.perToolReservedCost.set(
          params.toolName,
          Math.max(0, (state.perToolReservedCost.get(params.toolName) ?? estCost) - estCost),
        );
        if (reason === 'error') {
          this.recordExecutionFailure(state, `Tool "${params.toolName}" execution failed`);
        } else if (reason === 'denied') {
          this.recordPolicyBreach(state, `Tool "${params.toolName}" denied after reservation`);
        }
      },
    };

    return { allowed: true, lease, checks, counterexamples };
  }

  /**
   * Check whether actual affected records discovered during dryRun exceed limits.
   */
  checkAffectedRecordsPostDryRun(
    sessionId: string,
    toolName: string,
    affectedRecords: number,
  ): { ok: boolean; counterexample?: Counterexample } {
    const state = this.getOrCreateSession(sessionId);
    const toolLimits = this.config.perTool?.[toolName];

    if (
      this.config.maxAffectedRecordsPerCall !== undefined &&
      affectedRecords > this.config.maxAffectedRecordsPerCall
    ) {
      return {
        ok: false,
        counterexample: {
          rule: 'firewall:max_affected_records_per_call',
          phase: 'firewall',
          message: `Dry-run revealed ${affectedRecords} affected records, exceeding per-call cap ${this.config.maxAffectedRecordsPerCall}`,
          expected: `<= ${this.config.maxAffectedRecordsPerCall}`,
          actual: affectedRecords,
          remediationHint: `Narrow the operation to affect at most ${this.config.maxAffectedRecordsPerCall} records.`,
        },
      };
    }
    if (
      toolLimits?.maxAffectedRecordsPerCall !== undefined &&
      affectedRecords > toolLimits.maxAffectedRecordsPerCall
    ) {
      return {
        ok: false,
        counterexample: {
          rule: `firewall:tool_max_affected_per_call:${toolName}`,
          phase: 'firewall',
          message: `Dry-run revealed ${affectedRecords} affected records, exceeding "${toolName}" cap ${toolLimits.maxAffectedRecordsPerCall}`,
          expected: `<= ${toolLimits.maxAffectedRecordsPerCall}`,
          actual: affectedRecords,
          remediationHint: `Reduce affected records to <= ${toolLimits.maxAffectedRecordsPerCall}.`,
        },
      };
    }
    if (
      this.config.maxAffectedRecords !== undefined &&
      state.totalAffectedRecords + affectedRecords > this.config.maxAffectedRecords
    ) {
      return {
        ok: false,
        counterexample: {
          rule: 'firewall:max_affected_records',
          phase: 'firewall',
          message: `Dry-run would bring session affected records to ${state.totalAffectedRecords + affectedRecords}, exceeding cap ${this.config.maxAffectedRecords}`,
          expected: `<= ${this.config.maxAffectedRecords}`,
          actual: state.totalAffectedRecords + affectedRecords,
          remediationHint: 'Session record-modification quota reached.',
        },
      };
    }
    return { ok: true };
  }

  private recordExecutionFailure(state: SessionState, reason: string): void {
    state.consecutiveFailures += 1;
    const maxFailures = this.config.circuitBreaker?.maxConsecutiveFailures;
    if (maxFailures !== undefined && state.consecutiveFailures >= maxFailures) {
      state.killSwitchActive = true;
      state.killSwitchReason = `Consecutive failure threshold reached (${state.consecutiveFailures}/${maxFailures}): ${reason}`;
    }
  }

  private recordPolicyBreach(state: SessionState, reason: string): void {
    state.policyBreaches += 1;
    const maxBreaches = this.config.circuitBreaker?.maxPolicyBreaches;
    if (maxBreaches !== undefined && state.policyBreaches >= maxBreaches) {
      state.killSwitchActive = true;
      state.killSwitchReason = `Policy breach threshold reached (${state.policyBreaches}/${maxBreaches}): ${reason}`;
    }
  }

  recordExternalPolicyBreach(sessionId: string, reason: string): void {
    const state = this.getOrCreateSession(sessionId);
    this.recordPolicyBreach(state, reason);
  }

  tripKillSwitch(sessionId: string, reason = 'Manual kill switch activated'): void {
    const state = this.getOrCreateSession(sessionId);
    state.killSwitchActive = true;
    state.killSwitchReason = reason;
  }

  resetKillSwitch(sessionId: string): void {
    const state = this.getOrCreateSession(sessionId);
    state.killSwitchActive = false;
    delete state.killSwitchReason;
    state.consecutiveFailures = 0;
  }

  resetSession(sessionId: string): void {
    this.sessions.delete(sessionId);
    this.loopDetector?.resetSession(sessionId);
  }

  getSessionStats(sessionId: string): FirewallSessionSnapshot {
    const state = this.getOrCreateSession(sessionId);
    return {
      sessionId,
      totalCalls: state.totalCalls,
      totalCost: state.totalCost,
      reservedCost: state.reservedCost,
      totalAffectedRecords: state.totalAffectedRecords,
      inFlight: state.inFlight,
      consecutiveFailures: state.consecutiveFailures,
      policyBreaches: state.policyBreaches,
      killSwitchActive: state.killSwitchActive,
      ...(state.killSwitchReason !== undefined ? { killSwitchReason: state.killSwitchReason } : {}),
      perToolCalls: Object.fromEntries(state.perToolCalls),
      perToolCost: Object.fromEntries(state.perToolCost),
    };
  }
}
