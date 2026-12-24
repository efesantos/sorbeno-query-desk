import type {
  ColumnSchema,
  ForeignKeySchema,
  QueryResult,
  SchemaCatalog,
  TableSchema,
  WriteResult,
} from '../types.js';
import {
  type ApprovedWriteOptions,
  type DatabaseAdapter,
  type ReadExecutionOptions,
  convertQuestionPlaceholders,
  fingerprintDatabase,
  formatDialectPlaceholder,
  quoteDialectIdentifier,
  toSupportedCatalog,
} from './adapter.js';

export interface PostgresQueryResult {
  rows: Array<Record<string, unknown>>;
  rowCount?: number | null;
  fields?: Array<{ name: string }>;
}

export interface PostgresClientLike {
  query(text: string, values?: unknown[]): Promise<PostgresQueryResult>;
  release: () => void;
}

export interface PostgresQueryExecutor {
  query(text: string, values?: unknown[]): Promise<PostgresQueryResult>;
  connect?: () => Promise<PostgresClientLike>;
  end?: () => Promise<void>;
}

export class PostgresAdapter implements DatabaseAdapter {
  public readonly dialect = 'postgres' as const;
  public readonly databaseLabel: string;
  public readonly databaseIdentity: string;
  private readonly executor: PostgresQueryExecutor;
  private readonly schemaName: string;

  constructor(
    executor: PostgresQueryExecutor,
    options: { databaseLabel?: string; schemaName?: string; location?: string } = {}
  ) {
    this.executor = executor;
    this.schemaName = options.schemaName ?? 'public';
    this.databaseLabel = options.databaseLabel ?? `postgres:${this.schemaName}`;
    this.databaseIdentity = fingerprintDatabase(`postgres:${options.location ?? ''}:${this.schemaName}`);
  }

  public quoteIdentifier(identifier: string): string {
    return quoteDialectIdentifier('postgres', identifier);
  }

  public formatPlaceholder(indexOneBased: number): string {
    return formatDialectPlaceholder('postgres', indexOneBased);
  }

  private async withTransactionClient<T>(
    fn: (client: { query(text: string, values?: unknown[]): Promise<PostgresQueryResult> }) => Promise<T>
  ): Promise<T> {
    if (typeof this.executor.connect === 'function') {
      const client = await this.executor.connect();
      try {
        return await fn(client);
      } finally {
        client.release();
      }
    }
    return fn(this.executor);
  }

  public async introspect(): Promise<SchemaCatalog> {
    const tablesRes = await this.executor.query(
      `SELECT table_name
       FROM information_schema.tables
       WHERE table_schema = $1 AND table_type = 'BASE TABLE'
       ORDER BY table_name ASC`,
      [this.schemaName]
    );

    const colsRes = await this.executor.query(
      `SELECT table_name, column_name, data_type, is_nullable, column_default
       FROM information_schema.columns
       WHERE table_schema = $1
       ORDER BY table_name ASC, ordinal_position ASC`,
      [this.schemaName]
    );

    const pkRes = await this.executor.query(
      `SELECT kcu.table_name, kcu.column_name
       FROM information_schema.table_constraints tc
       JOIN information_schema.key_column_usage kcu
         ON tc.constraint_name = kcu.constraint_name
        AND tc.table_schema = kcu.table_schema
       WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = $1
       ORDER BY kcu.table_name ASC, kcu.ordinal_position ASC`,
      [this.schemaName]
    );

    const fkRes = await this.executor.query(
      `SELECT kcu.table_name AS from_table,
              kcu.column_name AS from_column,
              ccu.table_name AS to_table,
              ccu.column_name AS to_column
       FROM information_schema.table_constraints tc
       JOIN information_schema.key_column_usage kcu
         ON tc.constraint_name = kcu.constraint_name
        AND tc.table_schema = kcu.table_schema
       JOIN information_schema.constraint_column_usage ccu
         ON ccu.constraint_name = tc.constraint_name
        AND ccu.table_schema = tc.table_schema
       WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = $1`,
      [this.schemaName]
    );

    const countRes = await this.executor.query(
      `SELECT relname AS table_name, GREATEST(reltuples::bigint, 0) AS row_count
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = $1 AND c.relkind = 'r'`,
      [this.schemaName]
    );

    const pkMap = new Map<string, Set<string>>();
    for (const row of pkRes.rows) {
      const t = String(row.table_name);
      const set = pkMap.get(t) ?? new Set<string>();
      set.add(String(row.column_name));
      pkMap.set(t, set);
    }

    const fkMap = new Map<string, ForeignKeySchema[]>();
    for (const row of fkRes.rows) {
      const fromTable = String(row.from_table);
      const fk: ForeignKeySchema = {
        column: String(row.from_column),
        referencedTable: String(row.to_table),
        referencedColumn: String(row.to_column),
      };
      const list = fkMap.get(fromTable) ?? [];
      list.push(fk);
      fkMap.set(fromTable, list);
    }

    const countMap = new Map<string, number>();
    for (const row of countRes.rows) {
      countMap.set(String(row.table_name), Number(row.row_count ?? 0));
    }

    const colsByTable = new Map<string, ColumnSchema[]>();
    for (const row of colsRes.rows) {
      const t = String(row.table_name);
      const pks = pkMap.get(t) ?? new Set<string>();
      const list = colsByTable.get(t) ?? [];
      const colName = String(row.column_name);
      list.push({
        name: colName,
        type: String(row.data_type).toUpperCase(),
        nullable: String(row.is_nullable).toUpperCase() === 'YES',
        isPrimaryKey: pks.has(colName),
        defaultValue:
          row.column_default === null || row.column_default === undefined
            ? null
            : String(row.column_default),
      });
      colsByTable.set(t, list);
    }

    const tables: TableSchema[] = tablesRes.rows.map((r) => {
      const name = String(r.table_name);
      const pks = Array.from(pkMap.get(name) ?? []);
      return {
        name,
        columns: colsByTable.get(name) ?? [],
        primaryKeys: pks,
        foreignKeys: fkMap.get(name) ?? [],
        rowCount: countMap.get(name) ?? 0,
      };
    });

    return toSupportedCatalog({
      dialect: 'postgres',
      databaseLabel: this.databaseLabel,
      introspectedAt: new Date().toISOString(),
      tables,
      relationships: [],
    });
  }

  public async executeRead(
    sql: string,
    params: unknown[] = [],
    options: ReadExecutionOptions = {}
  ): Promise<QueryResult> {
    const start = performance.now();
    const rowLimit = Math.min(Math.max(1, options.rowLimit ?? 500), 500);
    const timeoutMs = Math.min(Math.max(50, options.timeoutMs ?? 2000), 10000);
    const pgSql = convertQuestionPlaceholders('postgres', sql);

    return this.withTransactionClient(async (client) => {
      await client.query('BEGIN TRANSACTION READ ONLY');
      try {
        await client.query(`SET LOCAL statement_timeout = ${Math.floor(timeoutMs)}`);
        const res = await client.query(pgSql, params);
        await client.query('COMMIT');
        const truncated = res.rows.length > rowLimit;
        const rows = truncated ? res.rows.slice(0, rowLimit) : res.rows;
        const columns =
          res.fields?.map((f) => f.name) ?? (rows.length > 0 ? Object.keys(rows[0]) : []);
        return {
          columns,
          rows,
          durationMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
          truncated,
        };
      } catch (err) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw err;
      }
    });
  }

  public async explainRead(sql: string, params: unknown[] = []): Promise<string[]> {
    const pgSql = convertQuestionPlaceholders('postgres', sql);
    return this.withTransactionClient(async (client) => {
      await client.query('BEGIN TRANSACTION READ ONLY');
      try {
        const res = await client.query(`EXPLAIN (FORMAT TEXT) ${pgSql}`, params);
        await client.query('COMMIT');
        return res.rows.map((r) => String(r['QUERY PLAN'] ?? Object.values(r).join(' ')));
      } catch (err) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw err;
      }
    });
  }

  public async executeApprovedWrite(
    sql: string,
    params: unknown[],
    options: ApprovedWriteOptions = {}
  ): Promise<WriteResult> {
    const pgSql = convertQuestionPlaceholders('postgres', sql);
    return this.withTransactionClient(async (client) => {
      await client.query('BEGIN');
      try {
        const res = await client.query(pgSql, params);
        const rowsAffected = Number(res.rowCount ?? 0);
        if (
          typeof options.expectedAffectedRows === 'number' &&
          rowsAffected !== options.expectedAffectedRows
        ) {
          await client.query('ROLLBACK');
          throw new Error(
            `Row-count drift detected: approved preview expected ${options.expectedAffectedRows} row(s), execution affected ${rowsAffected}. Transaction rolled back.`
          );
        }
        await client.query('COMMIT');
        return { rowsAffected };
      } catch (err) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw err;
      }
    });
  }

  public async close(): Promise<void> {
    if (this.executor.end) {
      await this.executor.end();
    }
  }
}
