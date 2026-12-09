import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { ExecutionReceipt, MaybePromise } from '../types.js';

export interface ReceiptStore {
  append(receipt: ExecutionReceipt): MaybePromise<void>;
  list(): MaybePromise<ExecutionReceipt[]>;
  getLast(): MaybePromise<ExecutionReceipt | undefined>;
}

export class InMemoryReceiptStore implements ReceiptStore {
  private readonly receipts: ExecutionReceipt[] = [];

  append(receipt: ExecutionReceipt): void {
    this.receipts.push(receipt);
  }

  list(): ExecutionReceipt[] {
    return [...this.receipts];
  }

  getLast(): ExecutionReceipt | undefined {
    return this.receipts[this.receipts.length - 1];
  }
}

/**
 * Append-only JSON Lines (.jsonl) file-backed receipt store for durable audit logs.
 */
export class JsonLinesReceiptStore implements ReceiptStore {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
    const dir = dirname(filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
  }

  append(receipt: ExecutionReceipt): void {
    appendFileSync(this.filePath, `${JSON.stringify(receipt)}\n`, 'utf8');
  }

  list(): ExecutionReceipt[] {
    if (!existsSync(this.filePath)) {
      return [];
    }
    const content = readFileSync(this.filePath, 'utf8');
    const lines = content
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    return lines.map((line) => JSON.parse(line) as ExecutionReceipt);
  }

  getLast(): ExecutionReceipt | undefined {
    const all = this.list();
    return all[all.length - 1];
  }
}

export function loadReceiptsFromFile(filePath: string): ExecutionReceipt[] {
  const raw = readFileSync(filePath, 'utf8').trim();
  if (!raw) return [];
  if (raw.startsWith('[')) {
    return JSON.parse(raw) as ExecutionReceipt[];
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as ExecutionReceipt);
}
