import type {
  AggregateMetric,
  AggregateQueryInput,
  FilterOperator,
  JsonRpcRequest,
  JsonRpcResponse,
  MutationOperation,
  MutationProposalInput,
  PrincipalContext,
  QueryFilter,
  QueryOrderBy,
  SchemaCatalog,
  TableQueryInput,
} from '../types.js';
import {
  type DatabaseAdapter,
  assertColumnAllowed,
  getTableOrThrow,
} from '../db/adapter.js';
import {
  PolicyError,
  assertColumnReadable,
  compileRlsPredicate,
  getAllowedColumns,
  getDeniedColumns,
} from '../governance/policy.js';
import { clampRowLimit } from '../governance/guardrails.js';
import type { GovernanceStore } from '../governance/store.js';

export const MCP_PROTOCOL_VERSION = '2025-03-26';

const ALLOWED_FILTER_OPS = new Set<FilterOperator>([
  'eq',
  'neq',
  'gt',
  'gte',
  'lt',
  'lte',
  'like',
  'in',
]);

const ALLOWED_AGG_FNS = new Set(['count', 'sum', 'avg', 'min', 'max']);

export class McpHandler {
  private readonly adapter: DatabaseAdapter;
  private readonly store: GovernanceStore;
  private catalog: SchemaCatalog;

  constructor(adapter: DatabaseAdapter, store: GovernanceStore, catalog: SchemaCatalog) {
    this.adapter = adapter;
    this.store = store;
    this.catalog = catalog;
  }

  public updateCatalog(catalog: SchemaCatalog): void {
    this.catalog = catalog;
  }

  public getCatalog(): SchemaCatalog {
    return this.catalog;
  }

  public async handleRequest(
    req: JsonRpcRequest,
    principal: PrincipalContext
  ): Promise<JsonRpcResponse | null> {
    if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id: req?.id ?? null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
      };
    }

    // Per JSON-RPC 2.0 Section 4.1, any request omitting `id` is a notification and receives no response
    const isNotification =
      !Object.prototype.hasOwnProperty.call(req, 'id') || req.id === undefined;
    if (isNotification) {
      return null;
    }

    const id = req.id ?? null;

    if (
      req.params !== undefined &&
      (typeof req.params !== 'object' || req.params === null || Array.isArray(req.params))
    ) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: expected JSON object.' },
      };
    }

    try {
      switch (req.method) {
        case 'initialize':
          return {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: MCP_PROTOCOL_VERSION,
              serverInfo: {
                name: 'Sorbeno Query Desk',
                version: '0.1.0',
                vendor: 'Sorbeno',
              },
              capabilities: {
                tools: { listChanged: false },
                resources: { subscribe: false, listChanged: false },
              },
            },
          };

        case 'ping':
          return { jsonrpc: '2.0', id, result: {} };

        case 'tools/list':
          return {
            jsonrpc: '2.0',
            id,
            result: {
              tools: this.buildToolDefinitions(principal),
            },
          };

        case 'tools/call':
          return {
            jsonrpc: '2.0',
            id,
            result: await this.handleToolCall(req.params ?? {}, principal),
          };

        case 'resources/list':
          return {
            jsonrpc: '2.0',
            id,
            result: {
              resources: this.buildResourceDefinitions(),
            },
          };

        case 'resources/read':
          return {
            jsonrpc: '2.0',
            id,
            result: this.handleResourceRead(req.params ?? {}, principal),
          };

        default:
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32601, message: `Method not found: ${req.method}` },
          };
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const code = err instanceof PolicyError ? -32003 : -32603;
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code,
          message,
          data: err instanceof PolicyError ? { policyCode: err.code } : undefined,
        },
      };
    }
  }

  private buildToolDefinitions(principal: PrincipalContext): Array<Record<string, unknown>> {
    const tableNames = this.catalog.tables.map((t) => t.name);
    // Note: Human approval/rejection/execution tools are intentionally excluded from MCP so autonomous clients cannot self-approve writes.
    return [
      {
        name: 'schema_overview',
        description:
          'Return introspected database tables, columns, primary keys, foreign keys, and relationships filtered to caller role visibility.',
        inputSchema: {
          type: 'object',
          properties: {
            table: {
              type: 'string',
              enum: tableNames,
              description: 'Optional single table name to inspect.',
            },
          },
          additionalProperties: false,
        },
      },
      {
        name: 'query_table',
        description:
          'Run a governed read-only parameterised query against an introspected table with RBAC column checks, relational RLS, and row caps.',
        inputSchema: {
          type: 'object',
          required: ['table'],
          properties: {
            table: { type: 'string', enum: tableNames },
            columns: { type: 'array', items: { type: 'string' } },
            filters: {
              type: 'array',
              items: {
                type: 'object',
                required: ['column', 'op', 'value'],
                properties: {
                  column: { type: 'string' },
                  op: { type: 'string', enum: Array.from(ALLOWED_FILTER_OPS) },
                  value: {},
                },
                additionalProperties: false,
              },
            },
            orderBy: {
              type: 'array',
              items: {
                type: 'object',
                required: ['column', 'direction'],
                properties: {
                  column: { type: 'string' },
                  direction: { type: 'string', enum: ['asc', 'desc'] },
                },
                additionalProperties: false,
              },
            },
            limit: { type: 'integer', minimum: 1, maximum: 500 },
            offset: { type: 'integer', minimum: 0 },
          },
          additionalProperties: false,
        },
      },
      {
        name: 'aggregate_table',
        description:
          'Run a governed read-only aggregation (count, sum, avg, min, max) grouped by allowlisted columns with RBAC and RLS enforced.',
        inputSchema: {
          type: 'object',
          required: ['table', 'metrics'],
          properties: {
            table: { type: 'string', enum: tableNames },
            groupBy: { type: 'array', items: { type: 'string' } },
            metrics: {
              type: 'array',
              minItems: 1,
              items: {
                type: 'object',
                required: ['fn'],
                properties: {
                  fn: { type: 'string', enum: ['count', 'sum', 'avg', 'min', 'max'] },
                  column: { type: 'string' },
                  alias: { type: 'string' },
                },
                additionalProperties: false,
              },
            },
            filters: { type: 'array' },
            limit: { type: 'integer', minimum: 1, maximum: 500 },
          },
          additionalProperties: false,
        },
      },
      {
        name: 'propose_mutation',
        description:
          'Queue a parameterised INSERT, UPDATE, or DELETE mutation for human approval in the Sorbeno Query Desk Approval Queue. Never writes directly to the database.',
        inputSchema: {
          type: 'object',
          required: ['table', 'operation', 'reason'],
          properties: {
            table: { type: 'string', enum: tableNames },
            operation: { type: 'string', enum: ['insert', 'update', 'delete'] },
            values: { type: 'object' },
            where: { type: 'object' },
            reason: { type: 'string', minLength: 3 },
          },
          additionalProperties: false,
        },
      },
      {
        name: 'list_approvals',
        description: `List pending and historical mutation approval requests visible to role "${principal.role}".`,
        inputSchema: {
          type: 'object',
          properties: {},
          additionalProperties: false,
        },
      },
    ];
  }

  private buildResourceDefinitions(): Array<Record<string, unknown>> {
    return [
      {
        uri: 'query-desk://schema/summary',
        name: 'Schema Overview',
        mimeType: 'application/json',
        description: 'Role-filtered introspected schema summary and relationships.',
      },
      ...this.catalog.tables.map((t) => ({
        uri: `query-desk://schema/table/${t.name}`,
        name: `Table ${t.name}`,
        mimeType: 'application/json',
        description: `Role-filtered column and foreign-key metadata for ${t.name}.`,
      })),
    ];
  }

  private handleResourceRead(
    params: Record<string, unknown>,
    principal: PrincipalContext
  ): Record<string, unknown> {
    const uri = typeof params.uri === 'string' ? params.uri : '';
    if (uri === 'query-desk://schema/summary') {
      const overview = this.buildFilteredSchemaOverview(principal);
      return {
        contents: [
          {
            uri,
            mimeType: 'application/json',
            text: JSON.stringify(overview, null, 2),
          },
        ],
      };
    }

    const prefix = 'query-desk://schema/table/';
    if (uri.startsWith(prefix)) {
      const tableName = uri.slice(prefix.length);
      const overview = this.buildFilteredSchemaOverview(principal, tableName);
      return {
        contents: [
          {
            uri,
            mimeType: 'application/json',
            text: JSON.stringify(overview, null, 2),
          },
        ],
      };
    }

    throw new PolicyError(`Unknown MCP resource URI: ${uri}`, 404, 'RESOURCE_NOT_FOUND');
  }

  private async handleToolCall(
    params: Record<string, unknown>,
    principal: PrincipalContext
  ): Promise<Record<string, unknown>> {
    const toolName = typeof params.name === 'string' ? params.name : '';
    const args =
      params.arguments && typeof params.arguments === 'object'
        ? (params.arguments as Record<string, unknown>)
        : {};

    try {
      let data: unknown;
      switch (toolName) {
        case 'schema_overview': {
          const table = typeof args.table === 'string' ? args.table : undefined;
          data = this.buildFilteredSchemaOverview(principal, table);
          this.store.appendAuditEvent(
            principal,
            'mcp.schema_overview',
            table ?? '*',
            'allowed',
            `Returned role-filtered schema overview (${this.catalog.tables.length} tables)`
          );
          break;
        }
        case 'query_table':
          data = await this.executeQueryTable(args as unknown as TableQueryInput, principal);
          break;
        case 'aggregate_table':
          data = await this.executeAggregateTable(args as unknown as AggregateQueryInput, principal);
          break;
        case 'propose_mutation':
          data = await this.store.proposeMutation(
            {
              table: String(args.table ?? ''),
              operation: String(args.operation ?? '') as MutationOperation,
              values:
                args.values && typeof args.values === 'object'
                  ? (args.values as Record<string, string | number | boolean | null>)
                  : undefined,
              where:
                args.where && typeof args.where === 'object'
                  ? (args.where as Record<string, string | number | boolean | null>)
                  : undefined,
              reason: String(args.reason ?? ''),
            } satisfies MutationProposalInput,
            principal,
            this.catalog,
            this.adapter
          );
          break;
        case 'list_approvals':
          data = this.store.listApprovals(principal);
          this.store.appendAuditEvent(
            principal,
            'mcp.list_approvals',
            'approval_requests',
            'allowed',
            `Listed role-scoped approvals`
          );
          break;
        default:
          throw new PolicyError(`Unknown or disallowed MCP tool "${toolName}".`, 400, 'UNKNOWN_TOOL');
      }

      return {
        content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        structuredContent: data,
        isError: false,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const policyCode = err instanceof PolicyError ? err.code : 'TOOL_ERROR';
      if (toolName !== 'propose_mutation') {
        this.store.appendAuditEvent(
          principal,
          `mcp.${toolName || 'unknown'}`,
          typeof args.table === 'string' ? args.table : 'mcp',
          'denied',
          message
        );
      }
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ error: message, code: policyCode }, null, 2),
          },
        ],
        structuredContent: { error: message, code: policyCode },
        isError: true,
      };
    }
  }

  public buildFilteredSchemaOverview(
    principal: PrincipalContext,
    onlyTable?: string
  ): {
    dialect: string;
    databaseLabel: string;
    role: string;
    regionId: number | null;
    tables: Array<{
      name: string;
      primaryKeys: string[];
      foreignKeys: SchemaCatalog['tables'][number]['foreignKeys'];
      columns: SchemaCatalog['tables'][number]['columns'];
      restrictedColumns: string[];
      rowCount: number;
    }>;
    relationships: SchemaCatalog['relationships'];
  } {
    const selectedTables = onlyTable
      ? [getTableOrThrow(this.catalog, onlyTable)]
      : this.catalog.tables;

    return {
      dialect: this.catalog.dialect,
      databaseLabel: this.catalog.databaseLabel,
      role: principal.role,
      regionId: principal.regionId ?? null,
      tables: selectedTables.map((t) => {
        const denied = new Set(getDeniedColumns(t.name, principal));
        return {
          name: t.name,
          primaryKeys: t.primaryKeys,
          foreignKeys: t.foreignKeys,
          columns: t.columns.filter((c) => !denied.has(c.name)),
          restrictedColumns: Array.from(denied),
          rowCount: principal.regionId !== undefined ? -1 : t.rowCount,
        };
      }),
      relationships: this.catalog.relationships,
    };
  }

  public async executeQueryTable(
    input: TableQueryInput,
    principal: PrincipalContext
  ): Promise<{
    table: string;
    columns: string[];
    rows: Array<Record<string, unknown>>;
    rowCount: number;
    truncated: boolean;
    durationMs: number;
    policyFilters: string[];
  }> {
    const table = getTableOrThrow(this.catalog, input.table);
    const q = (ident: string) => this.adapter.quoteIdentifier(ident);

    let selectedCols: string[];
    if (input.columns && input.columns.length > 0) {
      for (const col of input.columns) {
        assertColumnAllowed(table, col);
        assertColumnReadable(table, col, principal);
      }
      selectedCols = input.columns;
    } else {
      selectedCols = getAllowedColumns(table, principal);
    }

    const whereParts: string[] = [];
    const params: unknown[] = [];
    const policyFilters: string[] = [];

    const rls = compileRlsPredicate(table, principal, this.catalog, this.adapter.dialect, table.name, false);
    if (rls.clause) {
      whereParts.push(`(${rls.clause})`);
      params.push(...rls.params);
      if (rls.description) policyFilters.push(rls.description);
    }

    const denied = getDeniedColumns(table.name, principal);
    if (denied.length > 0) {
      policyFilters.push(`excluded restricted columns on ${table.name}: ${denied.join(', ')}`);
    }

    if (input.filters) {
      for (const f of input.filters) {
        this.appendFilterPredicate(table.name, f, principal, whereParts, params);
      }
    }

    const orderParts: string[] = [];
    if (input.orderBy) {
      for (const ob of input.orderBy as QueryOrderBy[]) {
        assertColumnAllowed(table, ob.column);
        assertColumnReadable(table, ob.column, principal);
        const dir = ob.direction === 'desc' ? 'DESC' : 'ASC';
        orderParts.push(`${q(table.name)}.${q(ob.column)} ${dir}`);
      }
    }

    const limit = clampRowLimit(input.limit);
    const offset = Math.max(0, Math.floor(input.offset ?? 0));

    const selectSql = selectedCols.map((c) => `${q(table.name)}.${q(c)}`).join(', ');
    const whereSql = whereParts.length > 0 ? ` WHERE ${whereParts.join(' AND ')}` : '';
    const orderSql = orderParts.length > 0 ? ` ORDER BY ${orderParts.join(', ')}` : '';
    const sql = `SELECT ${selectSql} FROM ${q(table.name)}${whereSql}${orderSql} LIMIT ? OFFSET ?`;
    params.push(limit, offset);

    const res = await this.adapter.executeRead(sql, params, { rowLimit: limit });
    this.store.appendAuditEvent(
      principal,
      'mcp.query_table',
      table.name,
      'allowed',
      `Returned ${res.rows.length} row(s) from ${table.name} (${policyFilters.join('; ') || 'unscoped'})`
    );

    return {
      table: table.name,
      columns: selectedCols,
      rows: res.rows,
      rowCount: res.rows.length,
      truncated: res.truncated,
      durationMs: res.durationMs,
      policyFilters,
    };
  }

  public async executeAggregateTable(
    input: AggregateQueryInput,
    principal: PrincipalContext
  ): Promise<{
    table: string;
    rows: Array<Record<string, unknown>>;
    rowCount: number;
    durationMs: number;
    policyFilters: string[];
  }> {
    const table = getTableOrThrow(this.catalog, input.table);
    const q = (ident: string) => this.adapter.quoteIdentifier(ident);

    if (!Array.isArray(input.metrics) || input.metrics.length === 0) {
      throw new PolicyError('aggregate_table requires at least one metric.', 400, 'METRICS_REQUIRED');
    }

    const selectParts: string[] = [];
    const groupParts: string[] = [];

    if (input.groupBy) {
      for (const col of input.groupBy) {
        assertColumnAllowed(table, col);
        assertColumnReadable(table, col, principal);
        selectParts.push(`${q(table.name)}.${q(col)}`);
        groupParts.push(`${q(table.name)}.${q(col)}`);
      }
    }

    for (let i = 0; i < input.metrics.length; i += 1) {
      const m = input.metrics[i] as AggregateMetric;
      if (!ALLOWED_AGG_FNS.has(m.fn)) {
        throw new PolicyError(`Unsupported aggregate function "${String(m.fn)}".`, 400, 'INVALID_AGGREGATE');
      }
      let expr: string;
      let defaultAlias: string;
      if (m.fn === 'count' && (!m.column || m.column === '*')) {
        expr = 'COUNT(*)';
        defaultAlias = 'row_count';
      } else {
        if (!m.column) {
          throw new PolicyError(`Aggregate "${m.fn}" requires a column name.`, 400, 'COLUMN_REQUIRED');
        }
        assertColumnAllowed(table, m.column);
        assertColumnReadable(table, m.column, principal);
        expr = `${m.fn.toUpperCase()}(${q(table.name)}.${q(m.column)})`;
        defaultAlias = `${m.fn}_${m.column}`;
      }
      const alias = m.alias && /^[A-Za-z_][A-Za-z0-9_]*$/.test(m.alias) ? m.alias : defaultAlias;
      selectParts.push(`${expr} AS ${q(alias)}`);
    }

    const whereParts: string[] = [];
    const params: unknown[] = [];
    const policyFilters: string[] = [];

    const rls = compileRlsPredicate(table, principal, this.catalog, this.adapter.dialect, table.name, false);
    if (rls.clause) {
      whereParts.push(`(${rls.clause})`);
      params.push(...rls.params);
      if (rls.description) policyFilters.push(rls.description);
    }

    if (input.filters) {
      for (const f of input.filters) {
        this.appendFilterPredicate(table.name, f, principal, whereParts, params);
      }
    }

    const limit = clampRowLimit(input.limit);
    const whereSql = whereParts.length > 0 ? ` WHERE ${whereParts.join(' AND ')}` : '';
    const groupSql = groupParts.length > 0 ? ` GROUP BY ${groupParts.join(', ')}` : '';
    const sql = `SELECT ${selectParts.join(', ')} FROM ${q(table.name)}${whereSql}${groupSql} LIMIT ?`;
    params.push(limit);

    const res = await this.adapter.executeRead(sql, params, { rowLimit: limit });
    this.store.appendAuditEvent(
      principal,
      'mcp.aggregate_table',
      table.name,
      'allowed',
      `Aggregated ${table.name} into ${res.rows.length} group(s)`
    );

    return {
      table: table.name,
      rows: res.rows,
      rowCount: res.rows.length,
      durationMs: res.durationMs,
      policyFilters,
    };
  }

  private appendFilterPredicate(
    tableName: string,
    filter: QueryFilter,
    principal: PrincipalContext,
    whereParts: string[],
    params: unknown[]
  ): void {
    const table = getTableOrThrow(this.catalog, tableName);
    assertColumnAllowed(table, filter.column);
    assertColumnReadable(table, filter.column, principal);

    if (!ALLOWED_FILTER_OPS.has(filter.op)) {
      throw new PolicyError(`Unsupported filter operator "${String(filter.op)}".`, 400, 'INVALID_OPERATOR');
    }

    for (const value of Array.isArray(filter.value) ? filter.value : [filter.value]) {
      if (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) {
        throw new PolicyError('Filter values must be strings, numbers, booleans, or null.', 400, 'INVALID_FILTER_VALUE');
      }
    }
    if (filter.op !== 'in' && Array.isArray(filter.value)) {
      throw new PolicyError(`Filter operator "${filter.op}" takes a single value.`, 400, 'INVALID_FILTER_VALUE');
    }

    const q = (ident: string) => this.adapter.quoteIdentifier(ident);
    const colRef = `${q(table.name)}.${q(filter.column)}`;

    if (filter.op === 'in') {
      if (!Array.isArray(filter.value) || filter.value.length === 0 || filter.value.length > 50) {
        throw new PolicyError('Filter operator "in" requires a non-empty array of up to 50 values.', 400, 'INVALID_IN_FILTER');
      }
      const placeholders = filter.value.map(() => '?').join(', ');
      whereParts.push(`${colRef} IN (${placeholders})`);
      params.push(...filter.value);
      return;
    }

    const opSqlMap: Record<Exclude<FilterOperator, 'in'>, string> = {
      eq: '=',
      neq: '!=',
      gt: '>',
      gte: '>=',
      lt: '<',
      lte: '<=',
      like: 'LIKE',
    };

    if (filter.value === null && (filter.op === 'eq' || filter.op === 'neq')) {
      whereParts.push(filter.op === 'eq' ? `${colRef} IS NULL` : `${colRef} IS NOT NULL`);
      return;
    }

    whereParts.push(`${colRef} ${opSqlMap[filter.op]} ?`);
    params.push(filter.value);
  }
}
