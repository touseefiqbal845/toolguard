// Core domain types & errors
export * from './types.js';

// Deterministic utilities & zero-dep schema validator
export { canonicalJson, normalizeForSimilarity, deepClone } from './utils/canonical.js';
export {
  sha256,
  hashValue,
  hmacSha256,
  safeEqualHex,
  signPayload,
  verifySignature,
  generateEd25519KeyPair,
  generateId,
} from './utils/crypto.js';
export {
  v,
  validateWithSchema,
  extractJsonSchema,
  type FieldSchema,
  type StringOptions,
  type NumberOptions,
} from './utils/validator.js';

// Module 1: Contracts, Capabilities & Signed Receipts
export * from './contracts/index.js';
export * from './receipts/index.js';

// Module 2: Blast-Radius & Budget Firewall
export * from './firewall/index.js';

// Module 3: Shadow / Diff-First Execution Sandbox
export * from './sandbox/index.js';

// Module 4: Transactional Tool Calling / Saga Engine
export * from './transactions/index.js';

// Module 5: Deterministic Replay & Time-Travel Debugger
export * from './replay/index.js';

// Unified Engine
export * from './engine/index.js';

// Plug-and-play Adapters
export * from './adapters/index.js';
