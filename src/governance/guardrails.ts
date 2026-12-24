import type { DbDialect, PrincipalContext, SchemaCatalog } from '../types.js';
import { getTableOrThrow, isValidIdentifierShape } from '../db/adapter.js';
import {
  PolicyError,
  buildScopedShadowCtes,
  getDeniedColumns,
} from './policy.js';

export const DEFAULT_ROW_LIMIT = 100;
export const MAX_ROW_LIMIT = 500;
export const DEFAULT_TIMEOUT_MS = 2000;
export const MAX_TIMEOUT_MS = 10000;
export const MAX_JOINED_TABLES = 4;

export class GuardrailError extends Error {
  public readonly code: string;
  public readonly statusCode: number;

  constructor(message: string, code = 'GUARDRAIL_REJECTED', statusCode = 400) {
    super(message);
    this.name = 'GuardrailError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

interface SqlToken {
  type: 'word' | 'string' | 'number' | 'symbol';
  value: string;
  upper: string;
  quoted?: boolean;
}

const FORBIDDEN_KEYWORDS = new Set([
  'INSERT',
  'UPDATE',
  'DELETE',
  'DROP',
  'ALTER',
  'CREATE',
  'REPLACE',
  'TRUNCATE',
  'ATTACH',
  'DETACH',
  'PRAGMA',
  'VACUUM',
  'GRANT',
  'REVOKE',
  'BEGIN',
  'COMMIT',
  'ROLLBACK',
  'SAVEPOINT',
  'RELEASE',
  'EXPLAIN',
  'ANALYZE',
  'REINDEX',
  'MERGE',
  'CALL',
  'EXEC',
  'EXECUTE',
  'INTO',
  'RECURSIVE',
  'UNION',
  'INTERSECT',
  'EXCEPT',
  'WITH',
  'NATURAL',
  // Both can read a table without SELECT, which would sidestep the shadowing CTEs.
  'TABLE',
  'VALUES',
]);

const FORBIDDEN_SYSTEM_TABLES = new Set([
  'sqlite_master',
  'sqlite_schema',
  'sqlite_temp_master',
  'sqlite_temp_schema',
  'pg_catalog',
  'pg_shadow',
  'pg_roles',
  'pg_user',
  'information_schema',
  'mysql',
]);

// Strict allowlist of safe read-only scalar and aggregate SQL functions
const ALLOWED_SQL_FUNCTIONS = new Set([
  'count',
  'sum',
  'avg',
  'min',
  'max',
  'round',
  'coalesce',
  'cast',
  'substr',
  'substring',
  'lower',
  'upper',
  'length',
  'abs',
  'ifnull',
  'nullif',
  'trim',
]);

// Keywords that can precede '(' in valid SQL expressions without being function calls
const NON_FUNCTION_PAREN_KEYWORDS = new Set([
  'SELECT',
  'BY',
  'IN',
  'NOT',
  'AND',
  'OR',
  'WHERE',
  'ON',
  'HAVING',
  'CASE',
  'WHEN',
  'THEN',
  'ELSE',
  'AS',
  'DISTINCT',
  'BETWEEN',
]);

export function clampRowLimit(requested?: number): number {
  if (requested === undefined || requested === null || !Number.isFinite(requested)) {
    return DEFAULT_ROW_LIMIT;
  }
  return Math.min(Math.max(1, Math.floor(requested)), MAX_ROW_LIMIT);
}

export function clampTimeoutMs(requested?: number): number {
  if (requested === undefined || requested === null || !Number.isFinite(requested)) {
    return DEFAULT_TIMEOUT_MS;
  }
  return Math.min(Math.max(50, Math.floor(requested)), MAX_TIMEOUT_MS);
}

export function tokenizeReadOnlySql(sql: string, allowPlaceholders = false): SqlToken[] {
  const tokens: SqlToken[] = [];
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];

    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Reject SQL comments outside string literals (--, /* */, MySQL #)
    if (ch === '-' && sql[i + 1] === '-') {
      throw new GuardrailError('SQL line comments (--) are rejected by read-only guardrails.', 'COMMENT_REJECTED');
    }
    if (ch === '/' && sql[i + 1] === '*') {
      throw new GuardrailError('SQL block comments (/* */) are rejected by read-only guardrails.', 'COMMENT_REJECTED');
    }
    if (ch === '#') {
      throw new GuardrailError('SQL hash comments (#) are rejected by read-only guardrails.', 'COMMENT_REJECTED');
    }

    // Reject SQLite bracketed identifiers and Postgres dollar-quoting/positional params
    if (ch === '[' || ch === ']') {
      throw new GuardrailError('Bracket-quoted identifiers ([...]) are rejected by guardrails.', 'BRACKET_IDENT_REJECTED');
    }
    if (ch === '$') {
      throw new GuardrailError('Dollar-quoted strings and positional $N parameters are rejected by guardrails.', 'DOLLAR_TOKEN_REJECTED');
    }

    // Reject unbound named/positional placeholders in custom SQL
    if (!allowPlaceholders && (ch === '?' || ch === ':' || ch === '@')) {
      throw new GuardrailError(
        `Parameter placeholder "${ch}" is not allowed in custom SQL inspection mode.`,
        'PLACEHOLDER_REJECTED'
      );
    }

    // Single-quoted string literal (reject backslashes to prevent MySQL/Postgres escape desync)
    if (ch === "'") {
      // Reject Postgres E'...' escape string prefix
      const prevTok = tokens[tokens.length - 1];
      if (prevTok && prevTok.type === 'word' && !prevTok.quoted && prevTok.upper === 'E') {
        throw new GuardrailError('Escape-prefixed string literals (E\'...\') are rejected by guardrails.', 'ESCAPE_STRING_REJECTED');
      }
      let str = '';
      i += 1;
      let closed = false;
      while (i < len) {
        if (sql[i] === '\\') {
          throw new GuardrailError('Backslash escapes inside SQL string literals are rejected to prevent dialect desync.', 'BACKSLASH_REJECTED');
        }
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            str += "'";
            i += 2;
          } else {
            i += 1;
            closed = true;
            break;
          }
        } else {
          str += sql[i];
          i += 1;
        }
      }
      if (!closed) {
        throw new GuardrailError('Unterminated SQL string literal.', 'SYNTAX_REJECTED');
      }
      tokens.push({ type: 'string', value: str, upper: str.toUpperCase() });
      continue;
    }

    // Double-quoted or backtick identifier
    if (ch === '"' || ch === '`') {
      const quote = ch;
      let ident = '';
      i += 1;
      let closed = false;
      while (i < len) {
        if (sql[i] === quote) {
          i += 1;
          closed = true;
          break;
        }
        ident += sql[i];
        i += 1;
      }
      if (!closed || ident.length === 0) {
        throw new GuardrailError('Malformed quoted SQL identifier.', 'SYNTAX_REJECTED');
      }
      // MySQL reads "..." as a string with backslash escapes, so odd characters could desync this tokenizer.
      if (!/^[A-Za-z0-9_ ]+$/.test(ident)) {
        throw new GuardrailError(
          'Quoted identifiers may contain only letters, digits, underscores, and spaces.',
          'QUOTED_IDENT_REJECTED'
        );
      }
      tokens.push({ type: 'word', value: ident, upper: ident.toUpperCase(), quoted: true });
      continue;
    }

    // Semicolon anywhere inside statement
    if (ch === ';') {
      throw new GuardrailError('Multiple SQL statements or embedded semicolons are rejected.', 'MULTI_STATEMENT_REJECTED');
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      let num = '';
      while (i < len && /[0-9.]/.test(sql[i])) {
        num += sql[i];
        i += 1;
      }
      tokens.push({ type: 'number', value: num, upper: num });
      continue;
    }

    // Words / identifiers
    if (/[A-Za-z_]/.test(ch)) {
      let word = '';
      while (i < len && /[A-Za-z0-9_]/.test(sql[i])) {
        word += sql[i];
        i += 1;
      }
      tokens.push({ type: 'word', value: word, upper: word.toUpperCase(), quoted: false });
      continue;
    }

    // Symbols
    tokens.push({ type: 'symbol', value: ch, upper: ch });
    i += 1;
  }

  return tokens;
}

export interface GuardedSqlResult {
  originalSql: string;
  wrappedSql: string;
  params: unknown[];
  referencedTables: string[];
  referencedColumns: string[];
  policyFilters: string[];
  rowLimit: number;
  timeoutMs: number;
}

export function validateAndWrapReadSql(
  rawSql: string,
  existingParams: unknown[],
  catalog: SchemaCatalog,
  principal: PrincipalContext,
  dialect: DbDialect,
  options: { rowLimit?: number; timeoutMs?: number } = {}
): GuardedSqlResult {
  const trimmed = rawSql.trim().replace(/;+\s*$/, '');
  if (!trimmed) {
    throw new GuardrailError('SQL query cannot be empty.', 'EMPTY_SQL');
  }

  const rowLimit = clampRowLimit(options.rowLimit);
  const timeoutMs = clampTimeoutMs(options.timeoutMs);

  const allowPlaceholders = existingParams.length > 0;
  const tokens = tokenizeReadOnlySql(trimmed, allowPlaceholders);
  if (tokens.length === 0) {
    throw new GuardrailError('SQL query cannot be empty.', 'EMPTY_SQL');
  }

  // Verify placeholder count matches existingParams strictly
  if (allowPlaceholders) {
    const qCount = tokens.filter((t) => t.type === 'symbol' && t.value === '?').length;
    if (qCount !== existingParams.length) {
      throw new GuardrailError(
        `Parameter placeholder count (${qCount}) does not match bound parameter count (${existingParams.length}).`,
        'PARAM_COUNT_MISMATCH'
      );
    }
  }

  if (tokens[0].type !== 'word' || tokens[0].upper !== 'SELECT') {
    throw new GuardrailError(
      'Only single read-only SELECT statements are permitted (DDL, DML, PRAGMA, and user WITH CTEs are blocked).',
      'NON_SELECT_REJECTED'
    );
  }

  // Check balanced parentheses across the entire token stream
  let parenDepth = 0;
  for (const tok of tokens) {
    if (tok.type === 'symbol' && tok.value === '(') parenDepth += 1;
    if (tok.type === 'symbol' && tok.value === ')') {
      parenDepth -= 1;
      if (parenDepth < 0) {
        throw new GuardrailError('Unbalanced closing parenthesis in SQL query.', 'UNBALANCED_PARENS');
      }
    }
  }
  if (parenDepth !== 0) {
    throw new GuardrailError('Unbalanced opening parenthesis in SQL query.', 'UNBALANCED_PARENS');
  }

  const referencedTables: string[] = [];
  const tableAliases = new Map<string, string>();
  const referencedColumns = new Set<string>();
  const catalogTableNames = new Set(catalog.tables.map((t) => t.name.toLowerCase()));

  let selectDepth = 0;
  let joinCount = 0;
  let joinConditionCount = 0;
  let inFromClause = false;
  let depth = 0;

  const FROM_CLAUSE_END_KEYWORDS = new Set(['WHERE', 'GROUP', 'ORDER', 'LIMIT', 'OFFSET', 'HAVING']);
  const SQL_CLAUSE_STARTERS = new Set([
    'WHERE', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'OUTER', 'ON', 'GROUP', 'ORDER', 'LIMIT', 'OFFSET', 'HAVING', 'CROSS', 'USING',
  ]);

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;
    const next = i + 1 < tokens.length ? tokens[i + 1] : null;

    if (tok.type === 'symbol' && tok.value === '(') depth += 1;
    if (tok.type === 'symbol' && tok.value === ')') depth -= 1;

    if (depth === 0 && tok.type === 'word' && !tok.quoted) {
      if (tok.upper === 'FROM') {
        inFromClause = true;
      } else if (FROM_CLAUSE_END_KEYWORDS.has(tok.upper)) {
        inFromClause = false;
      }
    }

    // Reject implicit comma-joins in FROM clause at top level
    if (inFromClause && depth === 0 && tok.type === 'symbol' && tok.value === ',') {
      throw new GuardrailError(
        'Implicit comma-joins in FROM clauses are rejected. Use explicit JOIN ... ON syntax against allowlisted tables.',
        'COMMA_JOIN_REJECTED'
      );
    }

    if (tok.type === 'word' && !tok.quoted) {
      if (FORBIDDEN_KEYWORDS.has(tok.upper)) {
        throw new GuardrailError(
          `Forbidden SQL keyword "${tok.upper}" rejected by read-only guardrails.`,
          'FORBIDDEN_KEYWORD'
        );
      }
      // SQLite accepts `x IN some_table`, which reads the raw table with no RLS or column masking.
      if (tok.upper === 'IN' && !(next?.type === 'symbol' && next.value === '(')) {
        throw new GuardrailError(
          'IN must be followed by a parenthesised value list; table operands are rejected.',
          'IN_TABLE_REJECTED'
        );
      }
      if (tok.upper === 'JOIN') joinCount += 1;
      if (tok.upper === 'ON' || tok.upper === 'USING') joinConditionCount += 1;
      if (tok.upper === 'SELECT') {
        selectDepth += 1;
        if (selectDepth > 1) {
          throw new GuardrailError(
            'Nested SELECT subqueries are rejected in custom SQL inspection mode to preserve deterministic RLS enforcement.',
            'SUBQUERY_REJECTED'
          );
        }
      }
      if (tok.upper === 'CROSS' && next?.type === 'word' && next.upper === 'JOIN') {
        throw new GuardrailError('Unconstrained CROSS JOIN is rejected by query cost guardrails.', 'CROSS_JOIN_REJECTED');
      }
    }

    // Strictly validate token immediately following FROM or JOIN
    if (prev?.type === 'word' && !prev.quoted && (prev.upper === 'FROM' || prev.upper === 'JOIN')) {
      if (tok.type !== 'word') {
        throw new GuardrailError(
          `Expected an allowlisted table name after ${prev.upper}, got "${tok.value}" (parenthesized or expression table targets are rejected).`,
          'INVALID_TABLE_TARGET'
        );
      }
      // Reject any schema-qualified table reference (e.g., main.properties, public.properties)
      if (next?.type === 'symbol' && next.value === '.') {
        throw new GuardrailError(
          `Schema-qualified table reference "${tok.value}.*" is rejected to preserve shadowing RLS isolation.`,
          'SCHEMA_QUALIFIER_REJECTED'
        );
      }
      const lower = tok.value.toLowerCase();
      if (FORBIDDEN_SYSTEM_TABLES.has(lower)) {
        throw new GuardrailError(
          `Access to system catalog "${tok.value}" is forbidden.`,
          'SYSTEM_TABLE_REJECTED'
        );
      }
      if (!isValidIdentifierShape(tok.value) || !catalogTableNames.has(lower)) {
        throw new GuardrailError(
          `Table "${tok.value}" is not in the introspected schema allowlist.`,
          'UNALLOWLISTED_TABLE'
        );
      }
      const canonicalTable = catalog.tables.find((t) => t.name.toLowerCase() === lower)!;
      referencedTables.push(canonicalTable.name);
      tableAliases.set(canonicalTable.name.toLowerCase(), canonicalTable.name);

      // Optional alias: FROM properties AS p OR FROM properties p
      let aliasIdx = i + 1;
      if (tokens[aliasIdx]?.type === 'word' && !tokens[aliasIdx].quoted && tokens[aliasIdx].upper === 'AS') {
        aliasIdx += 1;
      }
      const aliasCand = tokens[aliasIdx];
      if (aliasCand && aliasCand.type === 'word' && !SQL_CLAUSE_STARTERS.has(aliasCand.upper)) {
        tableAliases.set(aliasCand.value.toLowerCase(), canonicalTable.name);
      }
      continue;
    }

    if (tok.type === 'word') {
      const lower = tok.value.toLowerCase();

      if (FORBIDDEN_SYSTEM_TABLES.has(lower)) {
        throw new GuardrailError(
          `Access to system catalog "${tok.value}" is forbidden.`,
          'SYSTEM_TABLE_REJECTED'
        );
      }

      // Strict function allowlist check whenever a word precedes '('
      if (next?.type === 'symbol' && next.value === '(') {
        if (!NON_FUNCTION_PAREN_KEYWORDS.has(tok.upper) && !ALLOWED_SQL_FUNCTIONS.has(lower)) {
          throw new GuardrailError(
            `SQL function "${tok.value}()" is not in the read-only guardrail allowlist.`,
            'DISALLOWED_FUNCTION'
          );
        }
      }
    }
  }

  if (referencedTables.length === 0) {
    throw new GuardrailError('Read-only query must reference at least one introspected table via FROM.', 'NO_TABLE_REFERENCED');
  }

  if (joinConditionCount < joinCount) {
    throw new GuardrailError('Every JOIN requires an ON or USING condition.', 'CROSS_JOIN_REJECTED');
  }

  if (referencedTables.length > MAX_JOINED_TABLES) {
    throw new GuardrailError(
      `Query references ${referencedTables.length} tables, exceeding the guardrail limit of ${MAX_JOINED_TABLES}.`,
      'TOO_MANY_JOINS'
    );
  }

  // Enforce denied column checks, qualifier validation, and wildcard restrictions
  const uniqueTables = Array.from(new Set(referencedTables));
  const deniedColsByTable = new Map<string, Set<string>>();
  let anyTableHasDeniedColumns = false;
  const allDeniedColNames = new Set<string>();

  for (const tableName of uniqueTables) {
    const denied = getDeniedColumns(tableName, principal);
    if (denied.length > 0) {
      anyTableHasDeniedColumns = true;
      deniedColsByTable.set(tableName, new Set(denied.map((c) => c.toLowerCase())));
      for (const c of denied) allDeniedColNames.add(c.toLowerCase());
    }
  }

  const allowedColSet = new Map<string, string>();
  for (const tableName of uniqueTables) {
    const tbl = getTableOrThrow(catalog, tableName);
    for (const col of tbl.columns) {
      allowedColSet.set(col.name.toLowerCase(), `${tableName}.${col.name}`);
    }
  }

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;
    const next = i + 1 < tokens.length ? tokens[i + 1] : null;

    // Distinguish wildcard '*' (SELECT *, SELECT DISTINCT *, , *, alias.*) from arithmetic multiplication (col * 12)
    if (tok.type === 'symbol' && tok.value === '*') {
      const isCountStar =
        prev?.type === 'symbol' &&
        prev.value === '(' &&
        next?.type === 'symbol' &&
        next.value === ')' &&
        i >= 2 &&
        tokens[i - 2].type === 'word' &&
        tokens[i - 2].upper === 'COUNT';

      const isWildcardContext =
        (prev?.type === 'word' && (prev.upper === 'SELECT' || prev.upper === 'DISTINCT')) ||
        (prev?.type === 'symbol' && (prev.value === ',' || prev.value === '.'));

      if (!isCountStar && isWildcardContext && anyTableHasDeniedColumns) {
        throw new PolicyError(
          `Wildcard "*" selection is blocked for role "${principal.role}" on tables with restricted columns (${uniqueTables.filter((t) => deniedColsByTable.has(t)).join(', ')}). Specify allowed columns explicitly.`,
          403,
          'WILDCARD_COLUMN_DENIED'
        );
      }
    }

    // Fail closed on any dotted qualifier prefix not in tableAliases (blocks schema prefixes or unregistered tables)
    if (tok.type === 'symbol' && tok.value === '.' && prev?.type === 'word') {
      const prefixLower = prev.value.toLowerCase();
      if (!tableAliases.has(prefixLower)) {
        throw new GuardrailError(
          `Unregistered qualifier "${prev.value}" in dotted identifier expression is rejected.`,
          'UNREGISTERED_QUALIFIER'
        );
      }
    }

    if (tok.type === 'word') {
      const lower = tok.value.toLowerCase();
      if (prev?.type === 'symbol' && prev.value === '.' && i >= 2 && tokens[i - 2].type === 'word') {
        const prefixLower = tokens[i - 2].value.toLowerCase();
        const resolvedTable = tableAliases.get(prefixLower)!;
        const deniedSet = deniedColsByTable.get(resolvedTable);
        if (deniedSet?.has(lower)) {
          throw new PolicyError(
            `Role "${principal.role}" is denied access to restricted column "${resolvedTable}.${tok.value}".`,
            403,
            'COLUMN_DENIED'
          );
        }
        const tbl = getTableOrThrow(catalog, resolvedTable);
        if (!tbl.columns.some((c) => c.name.toLowerCase() === lower)) {
          throw new GuardrailError(
            `Column "${resolvedTable}.${tok.value}" is not in the introspected schema allowlist.`,
            'UNALLOWLISTED_COLUMN'
          );
        }
        referencedColumns.add(`${resolvedTable}.${tok.value}`);
      } else if (!(prev?.type === 'word' && (prev.upper === 'FROM' || prev.upper === 'JOIN'))) {
        if (allDeniedColNames.has(lower)) {
          throw new PolicyError(
            `Role "${principal.role}" is denied access to restricted column "${tok.value}".`,
            403,
            'COLUMN_DENIED'
          );
        }
        const matchedQualified = allowedColSet.get(lower);
        if (matchedQualified) {
          referencedColumns.add(matchedQualified);
        }
      }
    }
  }

  const { cteSql, cteParams, policyFilters } = buildScopedShadowCtes(
    uniqueTables,
    principal,
    catalog,
    dialect
  );

  const wrappedSql = `${cteSql}SELECT * FROM (${trimmed}) AS _query_desk_cap LIMIT ?`;
  const params = [...cteParams, ...existingParams, rowLimit];

  return {
    originalSql: trimmed,
    wrappedSql,
    params,
    referencedTables: uniqueTables,
    referencedColumns: Array.from(referencedColumns),
    policyFilters,
    rowLimit,
    timeoutMs,
  };
}
