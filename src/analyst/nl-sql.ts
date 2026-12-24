import type {
  AnalystCitation,
  AnalystExecutionResult,
  AnalystPreviewResult,
  ByokConfig,
  ColumnSchema,
  PrincipalContext,
  SchemaCatalog,
  TableSchema,
} from '../types.js';
import type { DatabaseAdapter } from '../db/adapter.js';
import { getAllowedColumns, getDeniedColumns } from '../governance/policy.js';
import {
  DEFAULT_ROW_LIMIT,
  DEFAULT_TIMEOUT_MS,
  GuardrailError,
  MAX_ROW_LIMIT,
  clampRowLimit,
  clampTimeoutMs,
  validateAndWrapReadSql,
} from '../governance/guardrails.js';
import type { GovernanceStore } from '../governance/store.js';
import { loadByokConfigFromEnv, translateWithByok } from './byok.js';

interface JoinEdge {
  fromTable: string;
  fromColumn: string;
  toTable: string;
  toColumn: string;
}

interface PlannedQuery {
  sql: string;
  params: unknown[];
  tables: string[];
  columns: string[];
  relationships: string[];
  notes: string[];
  rowLimit: number;
}

function normalizeWords(input: string): string[] {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function singularize(word: string): string {
  if (word.endsWith('ies') && word.length > 4) return `${word.slice(0, -3)}y`;
  if (word.endsWith('s') && word.length > 3 && !word.endsWith('ss')) return word.slice(0, -1);
  return word;
}

function isNumericCol(col: ColumnSchema): boolean {
  return /INT(?!ERVAL)|REAL|FLOAT|DOUBLE|DEC|NUM/.test(col.type.toUpperCase()) && !/POINT/i.test(col.type);
}

function isDateCol(col: ColumnSchema): boolean {
  const n = col.name.toLowerCase();
  return (
    col.type.toUpperCase().includes('DATE') ||
    n.endsWith('_on') ||
    n.endsWith('_date') ||
    n.endsWith('_month') ||
    n.endsWith('_at')
  );
}

function scoreIdentifierMatch(ident: string, questionLower: string, words: Set<string>): number {
  const lower = ident.toLowerCase();
  const spaced = lower.replace(/_/g, ' ');
  const singSpaced = spaced.split(' ').map(singularize).join(' ');
  if (questionLower.includes(lower) || questionLower.includes(spaced)) return 10;
  if (singSpaced.length > 3 && questionLower.includes(singSpaced)) return 8;

  const parts = lower
    .split('_')
    .filter((p) => p.length > 2 && p !== 'eur' && p !== 'sqm' && p !== 'id');
  let hits = 0;
  for (const part of parts) {
    if (words.has(part) || words.has(singularize(part))) {
      hits += 1;
    }
  }
  return hits * 3;
}

/**
 * Shortest join path that only follows foreign keys from child to parent. Every step matches at most
 * one row, so joining along it can never duplicate the starting table's rows and inflate a total.
 */
function findManyToOnePath(
  startTable: string,
  endTable: string,
  catalog: SchemaCatalog
): JoinEdge[] | null {
  const visited = new Set<string>([startTable]);
  const queue: Array<{ node: string; path: JoinEdge[] }> = [{ node: startTable, path: [] }];
  while (queue.length > 0) {
    const curr = queue.shift()!;
    if (curr.node === endTable) return curr.path;
    const edges = catalog.relationships
      .filter((rel) => rel.fromTable === curr.node && !visited.has(rel.toTable))
      .sort((x, y) => x.toTable.localeCompare(y.toTable));
    for (const edge of edges) {
      visited.add(edge.toTable);
      queue.push({ node: edge.toTable, path: [...curr.path, edge] });
    }
  }
  return null;
}

function reversePath(path: JoinEdge[]): JoinEdge[] {
  return path
    .map((e) => ({
      fromTable: e.toTable,
      fromColumn: e.toColumn,
      toTable: e.fromTable,
      toColumn: e.fromColumn,
    }))
    .reverse();
}

export class SqlAnalyst {
  private readonly adapter: DatabaseAdapter;
  private readonly store: GovernanceStore;
  private readonly byokConfig: ByokConfig;

  constructor(
    adapter: DatabaseAdapter,
    store: GovernanceStore,
    byokConfig: ByokConfig = loadByokConfigFromEnv()
  ) {
    this.adapter = adapter;
    this.store = store;
    this.byokConfig = byokConfig;
  }

  public getByokStatus(): { enabled: boolean; configured: boolean } {
    return {
      enabled: this.byokConfig.enabled,
      configured: Boolean(this.byokConfig.endpoint && this.byokConfig.apiKey),
    };
  }

  public async previewQuestion(
    question: string,
    catalog: SchemaCatalog,
    principal: PrincipalContext,
    options: { rowLimit?: number; timeoutMs?: number; useByok?: boolean } = {}
  ): Promise<AnalystPreviewResult> {
    const trimmed = question.trim();
    if (!trimmed) {
      throw new GuardrailError('Please enter a natural-language question.', 'EMPTY_QUESTION');
    }

    if (options.useByok) {
      const byokSql = await translateWithByok(trimmed, catalog, principal, this.byokConfig);
      return this.previewCustomSql(byokSql, catalog, principal, {
        ...options,
        questionLabel: trimmed,
        engine: 'byok',
        mode: 'natural_language',
      });
    }

    const planned = this.planDeterministicSql(trimmed, catalog, principal, options.rowLimit);
    const guarded = validateAndWrapReadSql(
      planned.sql,
      planned.params,
      catalog,
      principal,
      this.adapter.dialect,
      { rowLimit: planned.rowLimit, timeoutMs: options.timeoutMs }
    );

    const explainPlan = await this.adapter.explainRead(guarded.wrappedSql, guarded.params);

    const citations: AnalystCitation = {
      tables: Array.from(new Set([...planned.tables, ...guarded.referencedTables])),
      columns: Array.from(new Set([...planned.columns, ...guarded.referencedColumns])),
      relationships: planned.relationships,
      policyFilters: guarded.policyFilters,
      notes: planned.notes,
    };

    this.store.appendAuditEvent(
      principal,
      'analyst.preview_nl',
      citations.tables.join(','),
      'allowed',
      `Previewed local NL query: "${trimmed.slice(0, 80)}"`
    );

    return {
      mode: 'natural_language',
      question: trimmed,
      sql: planned.sql,
      params: planned.params,
      explainPlan,
      guardrails: {
        readOnly: true,
        rowLimit: guarded.rowLimit,
        maxRowLimit: MAX_ROW_LIMIT,
        timeoutMs: guarded.timeoutMs,
        shadowCteProtected: true,
      },
      citations,
      engine: 'local_deterministic',
    };
  }

  public async previewCustomSql(
    rawSql: string,
    catalog: SchemaCatalog,
    principal: PrincipalContext,
    options: {
      rowLimit?: number;
      timeoutMs?: number;
      questionLabel?: string;
      engine?: 'custom_sql' | 'byok';
      mode?: 'natural_language' | 'custom_sql';
    } = {}
  ): Promise<AnalystPreviewResult> {
    try {
      const guarded = validateAndWrapReadSql(
        rawSql,
        [],
        catalog,
        principal,
        this.adapter.dialect,
        { rowLimit: options.rowLimit, timeoutMs: options.timeoutMs }
      );
      const explainPlan = await this.adapter.explainRead(guarded.wrappedSql, guarded.params);
      const citations: AnalystCitation = {
        tables: guarded.referencedTables,
        columns: guarded.referencedColumns,
        relationships: [],
        policyFilters: guarded.policyFilters,
        notes: [
          'Read-only single-SELECT query verified by guardrails and scoped via server-generated RLS shadowing CTEs.',
        ],
      };

      this.store.appendAuditEvent(
        principal,
        'analyst.preview_sql',
        citations.tables.join(','),
        'allowed',
        `Dry-run preview passed for ${options.engine ?? 'custom_sql'}`
      );

      return {
        mode: options.mode ?? 'custom_sql',
        question: options.questionLabel ?? rawSql.trim(),
        sql: guarded.originalSql,
        params: [],
        explainPlan,
        guardrails: {
          readOnly: true,
          rowLimit: guarded.rowLimit,
          maxRowLimit: MAX_ROW_LIMIT,
          timeoutMs: guarded.timeoutMs,
          shadowCteProtected: true,
        },
        citations,
        engine: options.engine ?? 'custom_sql',
      };
    } catch (err) {
      this.store.appendAuditEvent(
        principal,
        'analyst.preview_sql',
        'sql_guardrails',
        'denied',
        err instanceof Error ? err.message : String(err)
      );
      throw err;
    }
  }

  public async executeQuery(
    input: {
      mode: 'natural_language' | 'custom_sql';
      question?: string;
      sql?: string;
      params?: unknown[];
      rowLimit?: number;
      timeoutMs?: number;
      useByok?: boolean;
    },
    catalog: SchemaCatalog,
    principal: PrincipalContext
  ): Promise<AnalystExecutionResult> {
    let preview: AnalystPreviewResult;
    if (input.mode === 'natural_language') {
      const qText = (input.question ?? '').trim();
      if (!qText) {
        throw new GuardrailError('Please enter a natural-language question.', 'EMPTY_QUESTION');
      }
      // If BYOK was already previewed and SQL supplied, execute that exact previewed SQL without calling BYOK a second time
      if (input.useByok && input.sql && input.sql.trim().length > 0) {
        preview = await this.previewCustomSql(input.sql, catalog, principal, {
          rowLimit: input.rowLimit,
          timeoutMs: input.timeoutMs,
          questionLabel: qText,
          engine: 'byok',
          mode: 'natural_language',
        });
      } else if (input.useByok) {
        preview = await this.previewQuestion(qText, catalog, principal, {
          rowLimit: input.rowLimit,
          timeoutMs: input.timeoutMs,
          useByok: true,
        });
      } else {
        const planned = this.planDeterministicSql(qText, catalog, principal, input.rowLimit);
        const guardedPreview = validateAndWrapReadSql(
          planned.sql,
          planned.params,
          catalog,
          principal,
          this.adapter.dialect,
          { rowLimit: planned.rowLimit, timeoutMs: input.timeoutMs }
        );
        const explainPlan = await this.adapter.explainRead(guardedPreview.wrappedSql, guardedPreview.params);
        preview = {
          mode: 'natural_language',
          question: qText,
          sql: planned.sql,
          params: planned.params,
          explainPlan,
          guardrails: {
            readOnly: true,
            rowLimit: guardedPreview.rowLimit,
            maxRowLimit: MAX_ROW_LIMIT,
            timeoutMs: guardedPreview.timeoutMs,
            shadowCteProtected: true,
          },
          citations: {
            tables: Array.from(new Set([...planned.tables, ...guardedPreview.referencedTables])),
            columns: Array.from(new Set([...planned.columns, ...guardedPreview.referencedColumns])),
            relationships: planned.relationships,
            policyFilters: guardedPreview.policyFilters,
            notes: planned.notes,
          },
          engine: 'local_deterministic',
        };
      }
    } else {
      preview = await this.previewCustomSql(input.sql ?? '', catalog, principal, {
        rowLimit: input.rowLimit,
        timeoutMs: input.timeoutMs,
      });
    }

    // Always re-validate and wrap right before execution
    const guarded = validateAndWrapReadSql(
      preview.sql,
      preview.params,
      catalog,
      principal,
      this.adapter.dialect,
      { rowLimit: preview.guardrails.rowLimit, timeoutMs: preview.guardrails.timeoutMs }
    );

    const result = await this.adapter.executeRead(guarded.wrappedSql, guarded.params, {
      rowLimit: guarded.rowLimit,
      timeoutMs: guarded.timeoutMs,
      isolated: this.adapter.dialect === 'sqlite',
    });

    this.store.appendAuditEvent(
      principal,
      'analyst.execute',
      preview.citations.tables.join(','),
      'allowed',
      `Executed read-only query (${result.rows.length} row(s), ${result.durationMs}ms)`
    );

    return {
      ...preview,
      columns: result.columns,
      rows: result.rows,
      rowCount: result.rows.length,
      durationMs: result.durationMs,
      truncated: result.truncated,
    };
  }

  private planDeterministicSql(
    question: string,
    catalog: SchemaCatalog,
    principal: PrincipalContext,
    requestedLimit?: number
  ): PlannedQuery {
    const qLower = question.toLowerCase();
    const rawWords = normalizeWords(question);
    const wordSet = new Set<string>();
    for (const w of rawWords) {
      wordSet.add(w);
      wordSet.add(singularize(w));
    }

    const q = (ident: string) => this.adapter.quoteIdentifier(ident);
    const notes: string[] = [];
    // Postgres only defines two-argument ROUND for NUMERIC
    const round = (fn: string, col: string) =>
      this.adapter.dialect === 'postgres'
        ? `ROUND(CAST(${fn}(${col}) AS NUMERIC), 2)`
        : `ROUND(${fn}(${col}), 2)`;

    // Detect intent signals
    const isListVerb = /\b(list|show|display|get)\b/.test(qLower) && !/\b(total|sum|average|avg|count|how many)\b/.test(qLower);
    const isCount = /\b(how many|count|number of)\b/.test(qLower);
    const isAvg = /\b(average|avg|mean)\b/.test(qLower);
    const isMax = /\b(highest|maximum|max)\b/.test(qLower);
    const isMin = /\b(lowest|minimum|min)\b/.test(qLower);
    const isSum =
      !isListVerb &&
      !isAvg &&
      !isCount &&
      (/\b(total|sum|revenue|spend)\b/.test(qLower) ||
        (/\b(valuation|cost|rent|amount)\b/.test(qLower) && !/\b(overdue|pending|paid)\b/.test(qLower)));
    const groupByPhraseMatch = qLower.match(/\b(?:grouped\s+by|group\s+by|by|per)\s+([a-z0-9_\s]{2,30})/);
    const dimPhrase = groupByPhraseMatch ? groupByPhraseMatch[1].trim() : '';
    const isTrend =
      /\b(trend|by month|per month|over time|history|month by month)\b/.test(qLower) ||
      (/\bmonthly\b/.test(qLower) && !/\bmonthly\s+(rent|fee|cost|rate)\b/.test(qLower) && !dimPhrase);
    const topMatch = qLower.match(/\btop\s+(\d+)\b/);
    const isTop = Boolean(topMatch) || /\b(top|largest|biggest)\b/.test(qLower);
    const topLimit = topMatch ? clampRowLimit(Number(topMatch[1])) : isTop ? 5 : clampRowLimit(requestedLimit ?? DEFAULT_ROW_LIMIT);

    // Match candidate tables
    const tableScores = catalog.tables
      .map((t) => ({
        table: t,
        score: this.scoreTable(t, qLower, wordSet),
      }))
      .sort((a, b) => b.score - a.score || a.table.name.localeCompare(b.table.name));

    // Match candidate numeric metric columns across all tables
    const metricMatches: Array<{ table: TableSchema; column: ColumnSchema; score: number }> = [];
    for (const t of catalog.tables) {
      const fkSet = new Set(t.foreignKeys.map((fk) => fk.column));
      const allowed = new Set(getAllowedColumns(t, principal));
      for (const col of t.columns) {
        if (!allowed.has(col.name) || col.isPrimaryKey || fkSet.has(col.name) || !isNumericCol(col)) {
          continue;
        }
        let score = scoreIdentifierMatch(col.name, qLower, wordSet);
        if (col.name.includes('amount') && wordSet.has('revenue')) score += 6;
        if (col.name.includes('rent') && wordSet.has('rent')) score += 6;
        if (col.name.includes('valuation') && wordSet.has('valuation')) score += 6;
        if (col.name.includes('cost') && (wordSet.has('cost') || wordSet.has('spend'))) score += 6;
        if (score > 0) {
          metricMatches.push({ table: t, column: col, score });
        }
      }
    }
    metricMatches.sort((a, b) => b.score - a.score || a.table.name.localeCompare(b.table.name));

    // Match dimension column after "by <dim>" / "per <dim>" / "grouped by <dim>"
    const dimWords = new Set(normalizeWords(dimPhrase).flatMap((w) => [w, singularize(w)]));

    let groupDim: { table: TableSchema; column: ColumnSchema; score: number } | null = null;
    if (dimPhrase && !isTrend) {
      const dimCandidates: Array<{ table: TableSchema; column: ColumnSchema; score: number }> = [];
      for (const t of catalog.tables) {
        const denied = new Set(getDeniedColumns(t.name, principal));
        for (const col of t.columns) {
          if (denied.has(col.name)) continue;
          // "occupancy status" must beat a plain "status" column that merely appears inside the phrase
          const exact = dimPhrase.startsWith(col.name.toLowerCase().replace(/_/g, ' ')) ? 5 : 0;
          const sc = scoreIdentifierMatch(col.name, dimPhrase, dimWords) + exact;
          if (sc > 0) {
            dimCandidates.push({ table: t, column: col, score: sc });
          }
        }
        // Check if "by region" / "by property" refers to a table's name column
        const tblScore = scoreIdentifierMatch(t.name, dimPhrase, dimWords);
        if (tblScore > 0) {
          const nameCol = t.columns.find((c) => /name|code|title/.test(c.name.toLowerCase()));
          if (nameCol && !denied.has(nameCol.name)) {
            dimCandidates.push({ table: t, column: nameCol, score: tblScore });
          }
        }
      }
      dimCandidates.sort((a, b) => b.score - a.score || a.table.name.localeCompare(b.table.name));
      if (dimCandidates.length > 0) {
        const bestDim = dimCandidates[0];
        // For "top <entity> by <numeric_metric>" treat "by <metric>" as ORDER BY ranking key, not GROUP BY dimension
        if (!(isTop && isNumericCol(bestDim.column))) {
          groupDim = bestDim;
        }
      }
    }

    // Choose primary table
    let primaryTable: TableSchema | null = null;
    if (tableScores[0] && tableScores[0].score > 0) {
      primaryTable = tableScores[0].table;
    } else if (metricMatches.length > 0) {
      primaryTable = metricMatches[0].table;
    } else if (groupDim) {
      primaryTable = groupDim.table;
    }

    if (!primaryTable) {
      const availableTables = catalog.tables.map((t) => t.name).join(', ');
      throw new GuardrailError(
        `Could not confidently match "${question}" to any introspected table or metric. Available tables: ${availableTables}. Try asking for example: "total monthly rent by asset class", "open maintenance tickets by priority", or "monthly rent invoice revenue trend".`,
        'UNRECOGNIZED_QUESTION'
      );
    }

    // Resolve metric column and disambiguate if multiple tables share the metric name
    let chosenMetric: { table: TableSchema; column: ColumnSchema } | null = null;
    const namedTable = primaryTable;
    const sameTableMetric = metricMatches.find((m) => m.table.name === namedTable.name);
    if (sameTableMetric) {
      chosenMetric = sameTableMetric;
    } else if (metricMatches.length > 0) {
      // Disambiguate ties (e.g., leases.monthly_rent_eur vs units.monthly_rent_eur), preferring tables
      // that can reach the requested grouping without duplicating rows
      const tied = metricMatches.filter((m) => m.score === metricMatches[0].score);
      const joinTarget = groupDim?.table ?? (isTop ? namedTable : null);
      const joinable = joinTarget
        ? tied.filter((m) => findManyToOnePath(m.table.name, joinTarget.name, catalog) !== null)
        : tied;
      const candidates = joinable.length > 0 ? joinable : tied;
      chosenMetric =
        candidates.find((m) => qLower.includes(singularize(m.table.name))) ??
        candidates.find((m) => m.table.name === 'units') ??
        candidates[0];
      const chosen = chosenMetric;
      if (tied.length > 1) {
        notes.push(
          `Disambiguated metric column "${chosen.column.name}" to "${chosen.table.name}.${chosen.column.name}" (also present on ${tied
            .filter((x) => x.table.name !== chosen.table.name)
            .map((x) => `${x.table.name}.${x.column.name}`)
            .join(', ')}).`
        );
      }
      // Aggregate from the table that owns the metric, so each of its rows is counted exactly once
      const aggregatesMetric =
        !isCount && !isTrend && (groupDim !== null || (!isTop && (isSum || isAvg || isMax || isMin)));
      if (aggregatesMetric || tableScores[0].score === 0) {
        primaryTable = chosen.table;
      }
    }

    // Detect explicit status / priority / occupancy filters from natural language
    const filters: Array<{ column: string; value: string }> = [];
    const filterTokens: Array<{ word: string; colCandidates: string[]; value: string }> = [
      { word: 'open', colCandidates: ['status'], value: 'open' },
      { word: 'resolved', colCandidates: ['status'], value: 'resolved' },
      { word: 'in_progress', colCandidates: ['status'], value: 'in_progress' },
      { word: 'paid', colCandidates: ['status'], value: 'paid' },
      { word: 'overdue', colCandidates: ['status'], value: 'overdue' },
      { word: 'pending', colCandidates: ['status'], value: 'pending' },
      { word: 'active', colCandidates: ['status'], value: 'active' },
      { word: 'vacant', colCandidates: ['occupancy_status', 'status'], value: 'vacant' },
      { word: 'occupied', colCandidates: ['occupancy_status', 'status'], value: 'occupied' },
      { word: 'high', colCandidates: ['priority'], value: 'high' },
      { word: 'medium', colCandidates: ['priority'], value: 'medium' },
      { word: 'low', colCandidates: ['priority'], value: 'low' },
    ];
    for (const ft of filterTokens) {
      if (wordSet.has(ft.word)) {
        const col = primaryTable.columns.find((c) => ft.colCandidates.includes(c.name.toLowerCase()));
        if (col) {
          filters.push({ column: col.name, value: ft.value });
        } else if (namedTable.columns.some((c) => ft.colCandidates.includes(c.name.toLowerCase()))) {
          throw new GuardrailError(
            `Cannot combine the "${ft.word}" filter on "${namedTable.name}" with a total from "${primaryTable.name}". Ask about one of them at a time.`,
            'UNRECOGNIZED_QUESTION'
          );
        } else {
          notes.push(`Word "${ft.word}" was not applied as a filter: "${primaryTable.name}" has no matching column.`);
        }
      }
    }

    // Build JOIN chain if groupDim lives on another table
    const joinTables: TableSchema[] = [primaryTable];
    const joinClauses: string[] = [];
    const relationships: string[] = [];
    const aliasMap = new Map<string, string>([[primaryTable.name, 't0']]);

    const ensureJoined = (targetTable: TableSchema, metricOwner = false): string => {
      const existing = aliasMap.get(targetTable.name);
      if (existing) return existing;
      const base = primaryTable!.name;
      let path = findManyToOnePath(base, targetTable.name, catalog);
      if (!path && metricOwner) {
        // Top-N sums the joined table per base row, so the safe direction is the reverse one
        const fromMetric = findManyToOnePath(targetTable.name, base, catalog);
        path = fromMetric && reversePath(fromMetric);
      }
      if (!path) {
        throw new GuardrailError(
          `No foreign-key path joins "${base}" to "${targetTable.name}" without counting rows more than once, so no answer is given.`,
          'NO_JOIN_PATH'
        );
      }
      for (const edge of path) {
        const fromAlias = aliasMap.get(edge.fromTable)!;
        if (!aliasMap.has(edge.toTable)) {
          const nextAlias = `t${aliasMap.size}`;
          aliasMap.set(edge.toTable, nextAlias);
          const toTbl = catalog.tables.find((t) => t.name === edge.toTable)!;
          joinTables.push(toTbl);
          joinClauses.push(
            `JOIN ${q(edge.toTable)} AS ${nextAlias} ON ${nextAlias}.${q(edge.toColumn)} = ${fromAlias}.${q(edge.fromColumn)}`
          );
          relationships.push(`${edge.fromTable}.${edge.fromColumn} = ${edge.toTable}.${edge.toColumn}`);
        }
      }
      return aliasMap.get(targetTable.name)!;
    };

    const pAlias = 't0';
    const whereParts: string[] = [];
    const params: unknown[] = [];
    const citedCols: string[] = [];

    for (const f of filters) {
      whereParts.push(`${pAlias}.${q(f.column)} = ?`);
      params.push(f.value);
      citedCols.push(`${primaryTable.name}.${f.column}`);
    }

    const whereSql = whereParts.length > 0 ? ` WHERE ${whereParts.join(' AND ')}` : '';
    const fromSql = `FROM ${q(primaryTable.name)} AS ${pAlias}${joinClauses.length > 0 ? ' ' + joinClauses.join(' ') : ''}`;

    // Case 1: Monthly time-series trend
    if (isTrend) {
      const dateCol =
        primaryTable.columns.find((c) => c.name.toLowerCase().includes('month')) ??
        primaryTable.columns.find((c) => isDateCol(c));
      if (!dateCol) {
        throw new GuardrailError(
          `Table "${primaryTable.name}" has no date or billing_month column for trend analysis.`,
          'NO_DATE_COLUMN'
        );
      }
      const castType = this.adapter.dialect === 'mysql' ? 'CHAR' : 'TEXT';
      const periodExpr = `SUBSTR(CAST(${pAlias}.${q(dateCol.name)} AS ${castType}), 1, 7)`;
      citedCols.push(`${primaryTable.name}.${dateCol.name}`);

      let metricSelect = 'COUNT(*) AS record_count';
      if (chosenMetric && chosenMetric.table.name === primaryTable.name && !isCount) {
        const fn = isAvg ? 'AVG' : isMax ? 'MAX' : isMin ? 'MIN' : 'SUM';
        metricSelect = `${round(fn, `${pAlias}.${q(chosenMetric.column.name)}`)} AS ${q(`${fn.toLowerCase()}_${chosenMetric.column.name}`)}, COUNT(*) AS record_count`;
        citedCols.push(`${primaryTable.name}.${chosenMetric.column.name}`);
      }

      const sql = `SELECT ${periodExpr} AS period, ${metricSelect} ${fromSql}${whereSql} GROUP BY ${periodExpr} ORDER BY period ASC`;
      return {
        sql,
        params,
        tables: joinTables.map((t) => t.name),
        columns: citedCols,
        relationships,
        notes,
        rowLimit: clampRowLimit(requestedLimit ?? 24),
      };
    }

    // Case 2: Grouped aggregation (by dimension)
    if (groupDim) {
      const dimAlias = ensureJoined(groupDim.table);
      const updatedFromSql = `FROM ${q(primaryTable.name)} AS ${pAlias}${joinClauses.length > 0 ? ' ' + joinClauses.join(' ') : ''}`;
      citedCols.push(`${groupDim.table.name}.${groupDim.column.name}`);

      let aggSelect = 'COUNT(*) AS record_count';
      let orderAlias = 'record_count';
      if (chosenMetric && !isCount) {
        const mAlias = ensureJoined(chosenMetric.table);
        const fn = isAvg ? 'AVG' : isMax ? 'MAX' : isMin ? 'MIN' : 'SUM';
        orderAlias = `${fn.toLowerCase()}_${chosenMetric.column.name}`;
        aggSelect = `${round(fn, `${mAlias}.${q(chosenMetric.column.name)}`)} AS ${q(orderAlias)}, COUNT(*) AS record_count`;
        citedCols.push(`${chosenMetric.table.name}.${chosenMetric.column.name}`);
      }

      const finalFrom = `FROM ${q(primaryTable.name)} AS ${pAlias}${joinClauses.length > 0 ? ' ' + joinClauses.join(' ') : ''}`;
      const sql = `SELECT ${dimAlias}.${q(groupDim.column.name)} AS ${q(groupDim.column.name)}, ${aggSelect} ${finalFrom || updatedFromSql}${whereSql} GROUP BY ${dimAlias}.${q(groupDim.column.name)} ORDER BY ${q(orderAlias)} DESC`;
      return {
        sql,
        params,
        tables: joinTables.map((t) => t.name),
        columns: citedCols,
        relationships,
        notes,
        rowLimit: topLimit,
      };
    }

    // Case 3: Top-N ranking (handles both same-table and joined-table numeric metrics)
    if (isTop) {
      const allowedCols = getAllowedColumns(primaryTable, principal);
      if (chosenMetric && chosenMetric.table.name !== primaryTable.name) {
        const mAlias = ensureJoined(chosenMetric.table, true);
        const joinedFrom = `FROM ${q(primaryTable.name)} AS ${pAlias} ${joinClauses.join(' ')}`;
        const selectCols = allowedCols.map((c) => `${pAlias}.${q(c)}`);
        for (const c of allowedCols) citedCols.push(`${primaryTable.name}.${c}`);
        citedCols.push(`${chosenMetric.table.name}.${chosenMetric.column.name}`);
        const metricAlias = `total_${chosenMetric.column.name}`;
        const sql = `SELECT ${selectCols.join(', ')}, ${round('SUM', `${mAlias}.${q(chosenMetric.column.name)}`)} AS ${q(metricAlias)} ${joinedFrom}${whereSql} GROUP BY ${selectCols.join(', ')} ORDER BY ${q(metricAlias)} DESC`;
        return {
          sql,
          params,
          tables: joinTables.map((t) => t.name),
          columns: citedCols,
          relationships,
          notes,
          rowLimit: topLimit,
        };
      }
      const selectCols = allowedCols.map((c) => `${pAlias}.${q(c)}`);
      for (const c of allowedCols) citedCols.push(`${primaryTable.name}.${c}`);
      const orderExpr =
        chosenMetric && chosenMetric.table.name === primaryTable.name
          ? `${pAlias}.${q(chosenMetric.column.name)} DESC`
          : primaryTable.primaryKeys[0]
          ? `${pAlias}.${q(primaryTable.primaryKeys[0])} ASC`
          : `${pAlias}.${q(allowedCols[0])} ASC`;
      const sql = `SELECT ${selectCols.join(', ')} ${fromSql}${whereSql} ORDER BY ${orderExpr}`;
      return {
        sql,
        params,
        tables: [primaryTable.name],
        columns: citedCols,
        relationships,
        notes,
        rowLimit: topLimit,
      };
    }

    // Case 4: Scalar aggregate (count/sum/avg/min/max without group-by)
    if (isCount || isAvg || isSum || isMax || isMin) {
      if (chosenMetric && chosenMetric.table.name === primaryTable.name && !isCount) {
        const fn = isAvg ? 'AVG' : isMax ? 'MAX' : isMin ? 'MIN' : 'SUM';
        const alias = `${fn.toLowerCase()}_${chosenMetric.column.name}`;
        citedCols.push(`${primaryTable.name}.${chosenMetric.column.name}`);
        const sql = `SELECT ${round(fn, `${pAlias}.${q(chosenMetric.column.name)}`)} AS ${q(alias)}, COUNT(*) AS record_count ${fromSql}${whereSql}`;
        return {
          sql,
          params,
          tables: [primaryTable.name],
          columns: citedCols,
          relationships,
          notes,
          rowLimit: 1,
        };
      }

      const sql = `SELECT COUNT(*) AS record_count ${fromSql}${whereSql}`;
      return {
        sql,
        params,
        tables: [primaryTable.name],
        columns: citedCols.length > 0 ? citedCols : [`${primaryTable.name}.*`],
        relationships,
        notes,
        rowLimit: 1,
      };
    }

    // Case 5: Governed tabular listing (strictly allowed columns only)
    const allowedCols = getAllowedColumns(primaryTable, principal);
    const selectCols = allowedCols.map((c) => `${pAlias}.${q(c)}`);
    for (const c of allowedCols) citedCols.push(`${primaryTable.name}.${c}`);
    const orderCol = chosenMetric?.table.name === primaryTable.name
      ? `${pAlias}.${q(chosenMetric.column.name)} DESC`
      : primaryTable.primaryKeys[0]
      ? `${pAlias}.${q(primaryTable.primaryKeys[0])} ASC`
      : `${pAlias}.${q(allowedCols[0])} ASC`;

    const sql = `SELECT ${selectCols.join(', ')} ${fromSql}${whereSql} ORDER BY ${orderCol}`;
    return {
      sql,
      params,
      tables: [primaryTable.name],
      columns: citedCols,
      relationships,
      notes,
      rowLimit: topLimit,
    };
  }

  private scoreTable(table: TableSchema, questionLower: string, words: Set<string>): number {
    let score = scoreIdentifierMatch(table.name, questionLower, words);
    if (table.name === 'rent_invoices' && (words.has('invoice') || words.has('revenue') || words.has('billing'))) {
      score += 8;
    }
    if (table.name === 'maintenance_tickets' && (words.has('ticket') || words.has('maintenance') || words.has('repair'))) {
      score += 8;
    }
    if (table.name === 'properties' && (words.has('property') || words.has('building') || words.has('valuation'))) {
      score += 8;
    }
    if (table.name === 'units' && (words.has('unit') || words.has('vacant') || words.has('occupancy'))) {
      score += 7;
    }
    if (table.name === 'tenants' && (words.has('tenant') || words.has('company') || words.has('lessee'))) {
      score += 8;
    }
    if (table.name === 'leases' && (words.has('lease') || words.has('contract'))) {
      score += 8;
    }
    return score;
  }
}

export { DEFAULT_TIMEOUT_MS, clampTimeoutMs };
