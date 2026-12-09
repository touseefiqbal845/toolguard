import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type {
  Counterexample,
  ExecutionReceipt,
  ReceiptDecision,
  StateDiff,
  ToolGuardErrorCode,
} from '../types.js';
import type { FirewallSessionSnapshot } from '../firewall/firewall.js';
import { deepClone } from '../utils/canonical.js';
import { generateId, hashValue } from '../utils/crypto.js';

export const TRACE_VERSION = '1.0' as const;

export interface TraceStep {
  stepIndex: number;
  timestamp: string;
  toolName: string;
  actor: string;
  scopes?: string[];
  input: unknown;
  inputHash: string;
  decision: ReceiptDecision;
  output?: unknown;
  error?: {
    code: ToolGuardErrorCode;
    message: string;
    counterexamples?: Counterexample[];
  };
  diff?: StateDiff;
  approvalId?: string;
  cost: number;
  durationMs: number;
  transactionId?: string;
  isCompensation?: boolean;
  overridden?: boolean;
  firewallSnapshot?: FirewallSessionSnapshot;
  receipt: ExecutionReceipt;
}

export interface ToolTrace {
  version: typeof TRACE_VERSION;
  traceId: string;
  sessionId: string;
  createdAt: string;
  updatedAt: string;
  parentTraceId?: string;
  forkedFromStep?: number;
  metadata?: Record<string, unknown>;
  steps: TraceStep[];
}

export class TraceRecorder {
  private readonly trace: ToolTrace;

  constructor(options: {
    sessionId: string;
    traceId?: string;
    parentTraceId?: string;
    forkedFromStep?: number;
    metadata?: Record<string, unknown>;
  }) {
    const now = new Date().toISOString();
    this.trace = {
      version: TRACE_VERSION,
      traceId: options.traceId ?? generateId('trace'),
      sessionId: options.sessionId,
      createdAt: now,
      updatedAt: now,
      ...(options.parentTraceId !== undefined ? { parentTraceId: options.parentTraceId } : {}),
      ...(options.forkedFromStep !== undefined ? { forkedFromStep: options.forkedFromStep } : {}),
      ...(options.metadata !== undefined ? { metadata: deepClone(options.metadata) } : {}),
      steps: [],
    };
  }

  record(step: Omit<TraceStep, 'stepIndex' | 'inputHash'> & { inputHash?: string }): TraceStep {
    const fullStep: TraceStep = {
      ...deepClone(step),
      stepIndex: this.trace.steps.length,
      inputHash: step.inputHash ?? hashValue(step.input),
    };
    this.trace.steps.push(fullStep);
    this.trace.updatedAt = new Date().toISOString();
    return fullStep;
  }

  getTrace(): ToolTrace {
    return deepClone(this.trace);
  }

  saveToFile(filePath: string): void {
    const dir = dirname(filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    writeFileSync(filePath, JSON.stringify(this.trace, null, 2), 'utf8');
  }

  static loadFromFile(filePath: string): ToolTrace {
    const raw = readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw) as ToolTrace;
    if (parsed.version !== TRACE_VERSION || !Array.isArray(parsed.steps)) {
      throw new Error(`Unsupported or invalid ToolTrace file: ${filePath}`);
    }
    return parsed;
  }
}
