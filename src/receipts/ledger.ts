import type {
  ExecutionReceipt,
  ReceiptDecision,
  RuleCheckResult,
  SigningConfig,
} from '../types.js';
import { canonicalJson } from '../utils/canonical.js';
import {
  generateId,
  hashValue,
  sha256,
  signPayload,
  verifySignature,
} from '../utils/crypto.js';
import { InMemoryReceiptStore, type ReceiptStore } from './store.js';

export const GENESIS_PREV_HASH = '0'.repeat(64);

export interface ReceiptBody {
  receiptId: string;
  sequence: number;
  prevHash: string;
  timestamp: string;
  sessionId: string;
  actor: string;
  toolName: string;
  inputHash: string;
  outputHash: string | null;
  decision: ReceiptDecision;
  rulesChecked: RuleCheckResult[];
  approvalId: string | null;
  cost: number;
  durationMs: number;
  transactionId?: string;
  error?: string;
}

export function computeReceiptHash(body: ReceiptBody): string {
  return sha256(canonicalJson(body));
}

export interface AppendReceiptInput {
  sessionId: string;
  actor: string;
  toolName: string;
  input: unknown;
  inputHash?: string;
  output?: unknown;
  hasOutput?: boolean;
  decision: ReceiptDecision;
  rulesChecked: RuleCheckResult[];
  approvalId?: string | null;
  cost: number;
  durationMs: number;
  transactionId?: string;
  error?: string;
  timestamp?: string;
}

export class ReceiptLedger {
  private readonly store: ReceiptStore;
  private readonly signing: SigningConfig;
  private chainQueue: Promise<unknown> = Promise.resolve();

  constructor(options: { store?: ReceiptStore; signing: SigningConfig }) {
    this.store = options.store ?? new InMemoryReceiptStore();
    this.signing = options.signing;
  }

  /**
   * Append a signed, hash-chained receipt. Serializes writes through an internal promise
   * queue so concurrent tool executions never fork or corrupt sequence numbers.
   */
  append(input: AppendReceiptInput): Promise<ExecutionReceipt> {
    const task = this.chainQueue.then(async () => {
      const last = await this.store.getLast();
      const sequence = last ? last.sequence + 1 : 0;
      const prevHash = last ? last.receiptHash : GENESIS_PREV_HASH;

      const body: ReceiptBody = {
        receiptId: generateId('rcpt'),
        sequence,
        prevHash,
        timestamp: input.timestamp ?? new Date().toISOString(),
        sessionId: input.sessionId,
        actor: input.actor,
        toolName: input.toolName,
        inputHash: input.inputHash ?? hashValue(input.input),
        outputHash: input.hasOutput ? hashValue(input.output) : null,
        decision: input.decision,
        rulesChecked: input.rulesChecked,
        approvalId: input.approvalId ?? null,
        cost: input.cost,
        durationMs: input.durationMs,
        ...(input.transactionId !== undefined ? { transactionId: input.transactionId } : {}),
        ...(input.error !== undefined ? { error: input.error } : {}),
      };

      const receiptHash = computeReceiptHash(body);
      const { signature, algorithm } = signPayload(receiptHash, this.signing);

      const receipt: ExecutionReceipt = {
        ...body,
        receiptHash,
        signature,
        signatureAlgorithm: algorithm,
      };

      await this.store.append(receipt);
      return receipt;
    });

    this.chainQueue = task.catch(() => undefined);
    return task;
  }

  async list(): Promise<ExecutionReceipt[]> {
    return this.store.list();
  }
}

export interface ChainVerificationError {
  index: number;
  receiptId: string;
  reason:
    | 'SEQUENCE_MISMATCH'
    | 'PREV_HASH_MISMATCH'
    | 'RECEIPT_HASH_MISMATCH'
    | 'INVALID_SIGNATURE';
  message: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  count: number;
  errors: ChainVerificationError[];
}

/**
 * Verifies an ordered array of ExecutionReceipts for:
 * 1. Continuous 0-based sequence numbers (detects deletions, insertions, reordering)
 * 2. Hash chain continuity (`prevHash === prior.receiptHash`, starting at GENESIS_PREV_HASH)
 * 3. Payload integrity (`computeReceiptHash(body) === receipt.receiptHash`)
 * 4. Cryptographic signature validity (HMAC-SHA256 or Ed25519)
 */
export function verifyReceiptChain(
  receipts: readonly ExecutionReceipt[],
  verificationKey:
    | string
    | Buffer
    | {
        algorithm?: 'hmac-sha256' | 'ed25519';
        secret?: string | Buffer;
        publicKey?: string | Buffer;
      },
): ChainVerificationResult {
  const errors: ChainVerificationError[] = [];
  let expectedPrevHash = GENESIS_PREV_HASH;

  const keyConfig =
    typeof verificationKey === 'string' || Buffer.isBuffer(verificationKey)
      ? { secret: verificationKey }
      : verificationKey;

  for (let i = 0; i < receipts.length; i++) {
    const receipt = receipts[i];
    if (!receipt) continue;

    if (receipt.sequence !== i) {
      errors.push({
        index: i,
        receiptId: receipt.receiptId,
        reason: 'SEQUENCE_MISMATCH',
        message: `Expected sequence ${i}, found ${receipt.sequence} (possible deletion, insertion, or reordering)`,
      });
    }

    if (receipt.prevHash !== expectedPrevHash) {
      errors.push({
        index: i,
        receiptId: receipt.receiptId,
        reason: 'PREV_HASH_MISMATCH',
        message: `Expected prevHash ${expectedPrevHash.slice(0, 12)}..., found ${receipt.prevHash.slice(0, 12)}...`,
      });
    }

    const body: ReceiptBody = {
      receiptId: receipt.receiptId,
      sequence: receipt.sequence,
      prevHash: receipt.prevHash,
      timestamp: receipt.timestamp,
      sessionId: receipt.sessionId,
      actor: receipt.actor,
      toolName: receipt.toolName,
      inputHash: receipt.inputHash,
      outputHash: receipt.outputHash,
      decision: receipt.decision,
      rulesChecked: receipt.rulesChecked,
      approvalId: receipt.approvalId,
      cost: receipt.cost,
      durationMs: receipt.durationMs,
      ...(receipt.transactionId !== undefined ? { transactionId: receipt.transactionId } : {}),
      ...(receipt.error !== undefined ? { error: receipt.error } : {}),
    };

    const recomputedHash = computeReceiptHash(body);
    if (recomputedHash !== receipt.receiptHash) {
      errors.push({
        index: i,
        receiptId: receipt.receiptId,
        reason: 'RECEIPT_HASH_MISMATCH',
        message: `Receipt body was tampered with: computed hash ${recomputedHash.slice(0, 12)}... != stored ${receipt.receiptHash.slice(0, 12)}...`,
      });
    }

    const sigValid = verifySignature(receipt.receiptHash, receipt.signature, {
      algorithm: keyConfig.algorithm ?? receipt.signatureAlgorithm ?? 'hmac-sha256',
      ...(keyConfig.secret !== undefined ? { secret: keyConfig.secret } : {}),
      ...(keyConfig.publicKey !== undefined ? { publicKey: keyConfig.publicKey } : {}),
    });

    if (!sigValid) {
      errors.push({
        index: i,
        receiptId: receipt.receiptId,
        reason: 'INVALID_SIGNATURE',
        message: `Cryptographic signature (${receipt.signatureAlgorithm}) failed verification`,
      });
    }

    expectedPrevHash = receipt.receiptHash;
  }

  return {
    valid: errors.length === 0,
    count: receipts.length,
    errors,
  };
}
