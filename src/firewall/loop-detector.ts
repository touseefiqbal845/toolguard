import { canonicalJson, normalizeForSimilarity } from '../utils/canonical.js';
import { sha256 } from '../utils/crypto.js';

export interface LoopDetectorConfig {
  /** Number of matching calls within the sliding window that triggers loop detection. Default: 3. */
  maxRepeats?: number;
  /** Number of recent calls retained in the sliding window. Default: 12. */
  windowSize?: number;
  /** Optional time window in ms; older calls are ignored. */
  windowMs?: number;
  /** Similarity threshold (0..1) for near-duplicate/fuzzy detection. Default: 0.85. */
  similarityThreshold?: number;
  /** Keys ignored when computing near-duplicate similarity (e.g. timestamps, requestId, nonce). */
  volatileKeys?: string[];
  /** Enable fuzzy near-duplicate matching in addition to exact matching. Default: true. */
  enableFuzzy?: boolean;
}

export interface LoopCheckResult {
  isLoop: boolean;
  matchType?: 'exact' | 'fuzzy';
  repeatCount: number;
  similarity?: number;
  message?: string;
}

interface CallFingerprint {
  toolName: string;
  exactHash: string;
  normalizedJson: string;
  bigrams: Set<string>;
  timestamp: number;
}

const DEFAULT_VOLATILE_KEYS = [
  'timestamp',
  'requestid',
  'request_id',
  'traceid',
  'trace_id',
  'nonce',
  'idempotencykey',
  'idempotency_key',
  'attempt',
  'retry',
];

function extractBigrams(text: string): Set<string> {
  const grams = new Set<string>();
  if (text.length < 2) {
    grams.add(text);
    return grams;
  }
  for (let i = 0; i < text.length - 1; i++) {
    grams.add(text.slice(i, i + 2));
  }
  return grams;
}

function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  const [smaller, larger] = a.size <= b.size ? [a, b] : [b, a];
  for (const item of smaller) {
    if (larger.has(item)) {
      intersection++;
    }
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 1 : intersection / union;
}

export class LoopDetector {
  private readonly maxRepeats: number;
  private readonly windowSize: number;
  private readonly windowMs: number | undefined;
  private readonly similarityThreshold: number;
  private readonly volatileKeys: Set<string>;
  private readonly enableFuzzy: boolean;
  private readonly history = new Map<string, CallFingerprint[]>();

  constructor(config?: LoopDetectorConfig) {
    this.maxRepeats = config?.maxRepeats ?? 3;
    this.windowSize = config?.windowSize ?? 12;
    this.windowMs = config?.windowMs;
    this.similarityThreshold = config?.similarityThreshold ?? 0.85;
    this.enableFuzzy = config?.enableFuzzy ?? true;
    this.volatileKeys = new Set(
      (config?.volatileKeys ?? DEFAULT_VOLATILE_KEYS).map((k) => k.toLowerCase()),
    );
  }

  /**
   * Check whether invoking (toolName, input) in sessionId constitutes a loop,
   * and record the invocation in the sliding window if allowed (or even if attempted).
   */
  checkAndRecord(
    sessionId: string,
    toolName: string,
    input: unknown,
    nowMs: number = Date.now(),
  ): LoopCheckResult {
    const rawHistory = this.history.get(sessionId) ?? [];
    const window = this.windowMs !== undefined
      ? rawHistory.filter((entry) => nowMs - entry.timestamp <= this.windowMs!)
      : rawHistory;

    const exactHash = sha256(`${toolName}:${canonicalJson(input)}`);
    const normalizedObj = normalizeForSimilarity(input, this.volatileKeys);
    const normalizedJson = canonicalJson(normalizedObj);
    const bigrams = extractBigrams(normalizedJson);

    let exactMatches = 0;
    let fuzzyMatches = 0;
    let bestSimilarity = 0;

    for (const prev of window) {
      if (prev.toolName !== toolName) continue;
      if (prev.exactHash === exactHash) {
        exactMatches++;
        fuzzyMatches++;
        bestSimilarity = 1;
      } else if (this.enableFuzzy) {
        if (prev.normalizedJson === normalizedJson) {
          fuzzyMatches++;
          bestSimilarity = 1;
        } else {
          const sim = jaccardSimilarity(prev.bigrams, bigrams);
          if (sim >= this.similarityThreshold) {
            fuzzyMatches++;
            if (sim > bestSimilarity) {
              bestSimilarity = sim;
            }
          }
        }
      }
    }

    const entry: CallFingerprint = {
      toolName,
      exactHash,
      normalizedJson,
      bigrams,
      timestamp: nowMs,
    };
    window.push(entry);
    while (window.length > this.windowSize) {
      window.shift();
    }
    this.history.set(sessionId, window);

    // Current call + prior matches >= maxRepeats means loop detected
    const exactTotal = exactMatches + 1;
    if (exactTotal >= this.maxRepeats) {
      return {
        isLoop: true,
        matchType: 'exact',
        repeatCount: exactTotal,
        similarity: 1,
        message: `Exact loop detected: tool "${toolName}" called ${exactTotal} times with identical arguments (limit: ${this.maxRepeats - 1})`,
      };
    }

    const fuzzyTotal = fuzzyMatches + 1;
    if (this.enableFuzzy && fuzzyTotal >= this.maxRepeats) {
      return {
        isLoop: true,
        matchType: 'fuzzy',
        repeatCount: fuzzyTotal,
        similarity: Number(bestSimilarity.toFixed(3)),
        message: `Near-duplicate loop detected: tool "${toolName}" called ${fuzzyTotal} times with ~${Math.round(bestSimilarity * 100)}% similar arguments`,
      };
    }

    return {
      isLoop: false,
      repeatCount: Math.max(exactTotal, fuzzyTotal),
    };
  }

  resetSession(sessionId: string): void {
    this.history.delete(sessionId);
  }
}
