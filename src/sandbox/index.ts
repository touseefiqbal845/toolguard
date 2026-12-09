export {
  finalizeStateDiff,
  evaluateDiffPolicy,
  issueApprovalToken,
  verifyApprovalToken,
  ApprovalGate,
  type DiffPolicyEvaluation,
  type ApprovalTokenClaims,
  type ApprovalGateConfig,
  type ApprovalGateResult,
} from './diff-policy.js';

export {
  InMemorySnapshotSandbox,
  type SnapshotPreviewResult,
} from './memory-sandbox.js';

export {
  SqlGuardAnalyzer,
  type SqlGuardConfig,
  type SqlAnalysisResult,
} from './sql-guard.js';
