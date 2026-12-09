import type { DiffOperation, StateDiff } from '../types.js';
import { canonicalJson, deepClone } from '../utils/canonical.js';
import { finalizeStateDiff } from './diff-policy.js';

function computeObjectDiff(
  before: unknown,
  after: unknown,
  prefix: string,
  ops: DiffOperation[],
): void {
  if (canonicalJson(before) === canonicalJson(after)) {
    return;
  }

  // Handle arrays of objects with `id` or primitive arrays
  if (Array.isArray(before) && Array.isArray(after)) {
    const beforeHasIds = before.every(
      (x) => x !== null && typeof x === 'object' && 'id' in (x as Record<string, unknown>),
    );
    const afterHasIds = after.every(
      (x) => x !== null && typeof x === 'object' && 'id' in (x as Record<string, unknown>),
    );

    if (beforeHasIds && afterHasIds && (before.length > 0 || after.length > 0)) {
      const beforeMap = new Map<string, unknown>();
      for (const item of before) {
        beforeMap.set(String((item as Record<string, unknown>).id), item);
      }
      const afterMap = new Map<string, unknown>();
      for (const item of after) {
        afterMap.set(String((item as Record<string, unknown>).id), item);
      }

      for (const [id, item] of afterMap) {
        const target = prefix ? `${prefix}[id=${id}]` : `[id=${id}]`;
        if (!beforeMap.has(id)) {
          ops.push({ type: 'create', target, after: item, summary: `Create ${target}` });
        } else if (canonicalJson(beforeMap.get(id)) !== canonicalJson(item)) {
          ops.push({
            type: 'update',
            target,
            before: beforeMap.get(id),
            after: item,
            summary: `Update ${target}`,
          });
        }
      }
      for (const [id, item] of beforeMap) {
        if (!afterMap.has(id)) {
          const target = prefix ? `${prefix}[id=${id}]` : `[id=${id}]`;
          ops.push({ type: 'delete', target, before: item, summary: `Delete ${target}` });
        }
      }
      return;
    }

    const maxLen = Math.max(before.length, after.length);
    for (let i = 0; i < maxLen; i++) {
      const target = `${prefix}[${i}]`;
      if (i >= before.length) {
        ops.push({ type: 'create', target, after: after[i], summary: `Add ${target}` });
      } else if (i >= after.length) {
        ops.push({ type: 'delete', target, before: before[i], summary: `Remove ${target}` });
      } else if (canonicalJson(before[i]) !== canonicalJson(after[i])) {
        ops.push({
          type: 'update',
          target,
          before: before[i],
          after: after[i],
          summary: `Update ${target}`,
        });
      }
    }
    return;
  }

  // Handle plain objects
  if (
    before !== null &&
    after !== null &&
    typeof before === 'object' &&
    typeof after === 'object' &&
    !Array.isArray(before) &&
    !Array.isArray(after)
  ) {
    const bRec = before as Record<string, unknown>;
    const aRec = after as Record<string, unknown>;
    const keys = new Set([...Object.keys(bRec), ...Object.keys(aRec)]);
    for (const key of Array.from(keys).sort()) {
      const target = prefix ? `${prefix}.${key}` : key;
      const inBefore = Object.prototype.hasOwnProperty.call(bRec, key);
      const inAfter = Object.prototype.hasOwnProperty.call(aRec, key);
      if (!inBefore && inAfter) {
        ops.push({ type: 'create', target, after: aRec[key], summary: `Create ${target}` });
      } else if (inBefore && !inAfter) {
        ops.push({ type: 'delete', target, before: bRec[key], summary: `Delete ${target}` });
      } else {
        const bv = bRec[key];
        const av = aRec[key];
        if (
          bv !== null &&
          av !== null &&
          typeof bv === 'object' &&
          typeof av === 'object'
        ) {
          computeObjectDiff(bv, av, target, ops);
        } else if (canonicalJson(bv) !== canonicalJson(av)) {
          ops.push({
            type: 'update',
            target,
            before: bv,
            after: av,
            summary: `Update ${target}`,
          });
        }
      }
    }
    return;
  }

  ops.push({
    type: 'update',
    target: prefix || '$root',
    before,
    after,
    summary: `Update ${prefix || '$root'}`,
  });
}

export interface SnapshotPreviewResult<TState, TResult> {
  result: TResult;
  diff: StateDiff;
  nextState: TState;
  commit: () => TState;
}

/**
 * In-memory shadow snapshot sandbox: deep-clones structured state, executes a candidate
 * mutation against the isolated clone, computes exact added/updated/deleted diffs, and
 * commits to live state only when explicitly approved.
 */
export class InMemorySnapshotSandbox<TState extends Record<string, unknown>> {
  private state: TState;

  constructor(initialState: TState) {
    this.state = deepClone(initialState);
  }

  getState(): TState {
    return deepClone(this.state);
  }

  setState(nextState: TState): void {
    this.state = deepClone(nextState);
  }

  async preview<TResult>(
    mutator: (shadowState: TState) => TResult | Promise<TResult>,
  ): Promise<SnapshotPreviewResult<TState, TResult>> {
    const beforeSnapshot = deepClone(this.state);
    const workingClone = deepClone(this.state);
    const result = await mutator(workingClone);

    const operations: DiffOperation[] = [];
    computeObjectDiff(beforeSnapshot, workingClone, '', operations);

    const destructive = operations.some((op) => op.type === 'delete');
    const created = operations.filter((op) => op.type === 'create').length;
    const updated = operations.filter((op) => op.type === 'update').length;
    const deleted = operations.filter((op) => op.type === 'delete').length;

    const parts: string[] = [];
    if (created > 0) parts.push(`${created} created`);
    if (updated > 0) parts.push(`${updated} updated`);
    if (deleted > 0) parts.push(`${deleted} deleted`);
    const summary = parts.length > 0 ? `State diff: ${parts.join(', ')}` : 'No state changes';

    const diff = finalizeStateDiff({
      operations,
      affectedCount: operations.length,
      destructive,
      summary,
      before: beforeSnapshot,
      after: workingClone,
    });

    return {
      result,
      diff,
      nextState: workingClone,
      commit: () => {
        this.state = deepClone(workingClone);
        return this.getState();
      },
    };
  }
}
