/**
 * Deterministic canonical JSON serialization so equivalent objects always hash identically,
 * regardless of key insertion order, nested objects, Dates, BigInts, Maps, or Sets.
 */

function normalizeValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return String(value);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === 'bigint') {
    return `${value.toString()}n`;
  }
  if (value instanceof Date) {
    return { __type: 'Date', value: value.toISOString() };
  }
  if (value instanceof RegExp) {
    return { __type: 'RegExp', value: value.toString() };
  }
  if (Buffer.isBuffer(value)) {
    return { __type: 'Buffer', value: value.toString('base64') };
  }
  if (value instanceof Error) {
    return {
      __type: 'Error',
      name: value.name,
      message: value.message,
    };
  }
  if (typeof value === 'object') {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map((item) => normalizeValue(item, seen));
      }
      if (value instanceof Set) {
        const items = Array.from(value, (item) => normalizeValue(item, seen));
        items.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
        return { __type: 'Set', value: items };
      }
      if (value instanceof Map) {
        const entries = Array.from(value.entries(), ([k, v]) => [
          normalizeValue(k, seen),
          normalizeValue(v, seen),
        ]);
        entries.sort((a, b) => JSON.stringify(a[0]).localeCompare(JSON.stringify(b[0])));
        return { __type: 'Map', value: entries };
      }

      const record = value as Record<string, unknown>;
      const keys = Object.keys(record).sort();
      const sorted: Record<string, unknown> = {};
      for (const key of keys) {
        const v = record[key];
        if (v !== undefined && typeof v !== 'function' && typeof v !== 'symbol') {
          sorted[key] = normalizeValue(v, seen);
        }
      }
      return sorted;
    } finally {
      seen.delete(value);
    }
  }
  return String(value);
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalizeValue(value, new WeakSet<object>()));
}

/**
 * Normalize strings/whitespace and trim noisy volatile keys for fuzzy loop detection.
 */
export function normalizeForSimilarity(value: unknown, volatileKeys: ReadonlySet<string>): unknown {
  if (typeof value === 'string') {
    return value.trim().toLowerCase().replace(/\s+/g, ' ');
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? Math.round(value * 100) / 100 : value;
  }
  if (Array.isArray(value)) {
    return value.map((v) => normalizeForSimilarity(v, volatileKeys));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record).sort()) {
      if (volatileKeys.has(key.toLowerCase())) {
        continue;
      }
      const v = record[key];
      if (v !== undefined) {
        out[key] = normalizeForSimilarity(v, volatileKeys);
      }
    }
    return out;
  }
  return value;
}

export function deepClone<T>(value: T): T {
  if (typeof structuredClone === 'function') {
    try {
      return structuredClone(value);
    } catch {
      // Fallback for values with non-cloneable properties
    }
  }
  return JSON.parse(JSON.stringify(value)) as T;
}
