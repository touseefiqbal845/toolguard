import type { Counterexample, DiffOperation, StateDiff } from '../types.js';
import { finalizeStateDiff } from './diff-policy.js';

export interface SqlGuardConfig {
  /** Allowed tables (case-insensitive). If set, querying/modifying other tables is denied. */
  allowedTables?: string[];
  /** Explicitly blocked tables (case-insensitive). */
  blockedTables?: string[];
  /** Allow destructive DDL/DML like DROP, TRUNCATE, ALTER. Default: false. */
  allowDdl?: boolean;
  /** Allow stacked multi-statements separated by semicolons. Default: false. */
  allowStackedQueries?: boolean;
  /** Require a non-trivial WHERE clause on UPDATE and DELETE. Default: true. */
  requireWhereOnMutations?: boolean;
  /** Require a LIMIT clause on SELECT statements. Default: false. */
  requireLimitOnSelect?: boolean;
  /** Maximum allowed LIMIT value if present. */
  maxSelectLimit?: number;
  /** Allow DELETE statements at all. Default: false unless explicitly enabled. */
  allowDelete?: boolean;
  /** Allow UPDATE statements. Default: true (subject to WHERE check). */
  allowUpdate?: boolean;
  /** Allow INSERT statements. Default: true. */
  allowInsert?: boolean;
}

export interface SqlAnalysisResult {
  safe: boolean;
  statementType: 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE' | 'DDL' | 'UNKNOWN';
  tables: string[];
  destructive: boolean;
  violations: Counterexample[];
  diff: StateDiff;
}

/**
 * Strips SQL comments and replaces single/double-quoted string literals with empty placeholders
 * so keyword/semicolon detection cannot be fooled by strings or comment-obfuscated injection.
 */
function stripCommentsAndStrings(sql: string): string {
  let out = '';
  let i = 0;
  const len = sql.length;
  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Single-line comment --
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < len && sql[i] !== '\n') i++;
      out += ' ';
      continue;
    }
    // Block comment /* ... */
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(sql[i] === '*' && sql[i + 1] === '/')) i++;
      i += 2;
      out += ' ';
      continue;
    }
    // Single-quoted string literal
    if (ch === "'") {
      i++;
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      out += "''";
      continue;
    }
    // Double-quoted identifier (keep identifier characters, strip quotes)
    if (ch === '"') {
      i++;
      let ident = '';
      while (i < len && sql[i] !== '"') {
        ident += sql[i];
        i++;
      }
      i++;
      out += ident;
      continue;
    }

    out += ch;
    i++;
  }
  return out.replace(/\s+/g, ' ').trim();
}

function extractTables(cleanedSql: string): string[] {
  const tables = new Set<string>();
  const patterns = [
    /\bFROM\s+([a-zA-Z_][\w.]*)/gi,
    /\bJOIN\s+([a-zA-Z_][\w.]*)/gi,
    /\bINTO\s+([a-zA-Z_][\w.]*)/gi,
    /\bUPDATE\s+([a-zA-Z_][\w.]*)/gi,
    /\bTABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z_][\w.]*)/gi,
  ];
  for (const regex of patterns) {
    let match: RegExpExecArray | null;
    while ((match = regex.exec(cleanedSql)) !== null) {
      const tbl = match[1];
      if (tbl) {
        // Take final segment if schema-qualified (e.g., public.users -> users)
        const parts = tbl.split('.');
        const base = parts[parts.length - 1] ?? tbl;
        tables.add(base.toLowerCase());
      }
    }
  }
  return Array.from(tables);
}

function hasTautologicalWhere(cleanedSql: string): boolean {
  const whereMatch = /\bWHERE\b([\s\S]*?)(?:\bORDER\s+BY\b|\bGROUP\s+BY\b|\bLIMIT\b|\bRETURNING\b|$)/i.exec(
    cleanedSql,
  );
  if (!whereMatch || !whereMatch[1]) return false;
  const clause = whereMatch[1].trim();
  return /^(?:1\s*=\s*1|true|'[^']*'\s*=\s*'[^']*')$/i.test(clause);
}

/**
 * Deterministic SQL safety & blast-radius inspector.
 */
export class SqlGuardAnalyzer {
  private readonly config: SqlGuardConfig;

  constructor(config: SqlGuardConfig = {}) {
    this.config = config;
  }

  analyze(sql: string, estimatedRows?: number): SqlAnalysisResult {
    const violations: Counterexample[] = [];
    const cleaned = stripCommentsAndStrings(sql);

    if (!cleaned) {
      const ce: Counterexample = {
        rule: 'sql_guard:empty_query',
        phase: 'sandbox',
        field: 'sql',
        message: 'SQL query cannot be empty',
        remediationHint: 'Provide a valid single SQL statement.',
      };
      violations.push(ce);
      return {
        safe: false,
        statementType: 'UNKNOWN',
        tables: [],
        destructive: false,
        violations,
        diff: finalizeStateDiff({
          operations: [],
          affectedCount: 0,
          destructive: false,
          summary: 'Empty SQL query',
        }),
      };
    }

    // 1. Stacked query detection (strip single trailing semicolon first)
    const withoutTrailingSemi = cleaned.replace(/;\s*$/, '');
    if (!this.config.allowStackedQueries && withoutTrailingSemi.includes(';')) {
      violations.push({
        rule: 'sql_guard:no_stacked_queries',
        phase: 'sandbox',
        field: 'sql',
        message: 'Stacked multi-statement SQL queries are blocked (potential SQL injection)',
        expected: 'single SQL statement',
        actual: sql,
        remediationHint: 'Execute one parameterized SQL statement per tool call without chained semicolons.',
      });
    }

    // 2. Detect statement type & destructive DDL keywords anywhere in statement
    const upper = withoutTrailingSemi.toUpperCase();
    const ddlKeywords = ['DROP', 'TRUNCATE', 'ALTER', 'GRANT', 'REVOKE', 'CREATE'];
    const matchedDdl = ddlKeywords.find((kw) => new RegExp(`\\b${kw}\\b`, 'i').test(upper));

    let statementType: SqlAnalysisResult['statementType'] = 'UNKNOWN';
    if (matchedDdl && !upper.startsWith('SELECT')) {
      statementType = 'DDL';
    } else if (/^SELECT\b/.test(upper) || /^WITH\b/.test(upper)) {
      statementType = 'SELECT';
    } else if (/^INSERT\b/.test(upper)) {
      statementType = 'INSERT';
    } else if (/^UPDATE\b/.test(upper)) {
      statementType = 'UPDATE';
    } else if (/^DELETE\b/.test(upper)) {
      statementType = 'DELETE';
    }

    if (matchedDdl && !this.config.allowDdl) {
      violations.push({
        rule: `sql_guard:no_ddl:${matchedDdl.toLowerCase()}`,
        phase: 'sandbox',
        field: 'sql',
        message: `DDL/privileged SQL keyword "${matchedDdl}" is blocked`,
        expected: 'non-DDL statement',
        actual: matchedDdl,
        remediationHint: `Remove "${matchedDdl}" from the SQL query; schema/privilege changes are prohibited.`,
      });
    }

    // 3. Statement-specific policies
    if (statementType === 'DELETE' && this.config.allowDelete === false) {
      violations.push({
        rule: 'sql_guard:no_delete',
        phase: 'sandbox',
        field: 'sql',
        message: 'DELETE statements are disabled by SqlGuard policy',
        remediationHint: 'Use a soft-delete UPDATE or request elevated permission.',
      });
    }
    if (statementType === 'UPDATE' && this.config.allowUpdate === false) {
      violations.push({
        rule: 'sql_guard:no_update',
        phase: 'sandbox',
        field: 'sql',
        message: 'UPDATE statements are disabled by SqlGuard policy',
      });
    }
    if (statementType === 'INSERT' && this.config.allowInsert === false) {
      violations.push({
        rule: 'sql_guard:no_insert',
        phase: 'sandbox',
        field: 'sql',
        message: 'INSERT statements are disabled by SqlGuard policy',
      });
    }

    // 4. Mandatory WHERE on UPDATE/DELETE
    const requireWhere = this.config.requireWhereOnMutations ?? true;
    if ((statementType === 'UPDATE' || statementType === 'DELETE') && requireWhere) {
      const hasWhere = /\bWHERE\b/i.test(withoutTrailingSemi);
      if (!hasWhere || hasTautologicalWhere(withoutTrailingSemi)) {
        violations.push({
          rule: 'sql_guard:require_where',
          phase: 'sandbox',
          field: 'sql',
          message: `${statementType} statement must include a specific, non-tautological WHERE clause`,
          expected: `${statementType} ... WHERE <specific condition>`,
          actual: sql,
          remediationHint: `Add a specific WHERE predicate (e.g., WHERE id = $1) to scope the ${statementType}.`,
        });
      }
    }

    // 5. LIMIT policy on SELECT
    if (statementType === 'SELECT') {
      const limitMatch = /\bLIMIT\s+(\d+)\b/i.exec(withoutTrailingSemi);
      if (this.config.requireLimitOnSelect && !limitMatch) {
        violations.push({
          rule: 'sql_guard:require_limit',
          phase: 'sandbox',
          field: 'sql',
          message: 'SELECT queries must include an explicit LIMIT clause',
          expected: `LIMIT <= ${this.config.maxSelectLimit ?? 100}`,
          actual: 'no LIMIT',
          remediationHint: `Append LIMIT ${this.config.maxSelectLimit ?? 100} to the query.`,
        });
      }
      if (limitMatch && limitMatch[1] && this.config.maxSelectLimit !== undefined) {
        const limitVal = Number(limitMatch[1]);
        if (limitVal > this.config.maxSelectLimit) {
          violations.push({
            rule: 'sql_guard:max_limit',
            phase: 'sandbox',
            field: 'sql',
            message: `SELECT LIMIT ${limitVal} exceeds maximum allowed limit ${this.config.maxSelectLimit}`,
            expected: `<= ${this.config.maxSelectLimit}`,
            actual: limitVal,
            remediationHint: `Reduce LIMIT to at most ${this.config.maxSelectLimit}.`,
          });
        }
      }
    }

    // 6. Table allowlist / blocklist
    const tables = extractTables(withoutTrailingSemi);
    const allowedSet = this.config.allowedTables
      ? new Set(this.config.allowedTables.map((t) => t.toLowerCase()))
      : null;
    const blockedSet = new Set((this.config.blockedTables ?? []).map((t) => t.toLowerCase()));

    for (const table of tables) {
      if (blockedSet.has(table)) {
        violations.push({
          rule: `sql_guard:blocked_table:${table}`,
          phase: 'sandbox',
          field: 'sql',
          message: `Access to table "${table}" is explicitly blocked`,
          actual: table,
          remediationHint: `Do not query or modify protected table "${table}".`,
        });
      }
      if (allowedSet && !allowedSet.has(table)) {
        violations.push({
          rule: `sql_guard:table_not_allowed:${table}`,
          phase: 'sandbox',
          field: 'sql',
          message: `Table "${table}" is not in the allowed tables list`,
          expected: this.config.allowedTables,
          actual: table,
          remediationHint: `Only access allowed tables: ${(this.config.allowedTables ?? []).join(', ')}.`,
        });
      }
    }

    const opType: DiffOperation['type'] =
      statementType === 'SELECT'
        ? 'read'
        : statementType === 'INSERT'
          ? 'create'
          : statementType === 'UPDATE'
            ? 'update'
            : statementType === 'DELETE' || statementType === 'DDL'
              ? 'delete'
              : 'execute';

    const destructive = statementType === 'DELETE' || statementType === 'DDL' || Boolean(matchedDdl);
    const operations: DiffOperation[] = (tables.length > 0 ? tables : ['database']).map((tbl) => ({
      type: opType,
      target: tbl,
      summary: `${statementType} on ${tbl}`,
    }));

    const affectedCount =
      estimatedRows !== undefined ? estimatedRows : statementType === 'SELECT' ? 0 : Math.max(1, operations.length);

    const diff = finalizeStateDiff({
      operations,
      affectedCount,
      destructive,
      summary: `${statementType} affecting ${affectedCount} row(s) on [${tables.join(', ') || 'unknown'}]`,
      metadata: {
        statementType,
        tables,
        sqlPreview: withoutTrailingSemi.slice(0, 200),
      },
    });

    return {
      safe: violations.length === 0,
      statementType,
      tables,
      destructive,
      violations,
      diff,
    };
  }
}
