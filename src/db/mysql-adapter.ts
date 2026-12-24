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
  fingerprintDatabase,
  formatDialectPlaceholder,
  quoteDialectIdentifier,
  toSupportedCatalog,
} from './adapter.js';

export type MysqlQueryTuple = [
  Array<Record<string, unknown>> | { affectedRows?: number; insertId?: number },
  Array<{ name: string }>?,
];

export interface MysqlConnectionLike {
  execute(sql: string, params?: unknown[]): Promise<MysqlQueryTuple>;
  query?(sql: string, params?: unknown[]): Promise<MysqlQueryTuple>;
  release: () => void;
}

export interface MysqlQueryExecutor {
  execute(sql: string, params?: unknown[]): Promise<MysqlQueryTuple>;
  query?(sql: string, params?: unknown[]): Promise<MysqlQueryTuple>;
  getConnection?: () => Promise<MysqlConnectionLike>;
  end?: () => Promise<void>;
}

export class MysqlAdapter implements DatabaseAdapter {
  public readonly dialect = 'mysql' as const;
  public readonly databaseLabel: string;
  public readonly databaseIdentity: string;
  private readonly executor: MysqlQueryExecutor;
  private readonly databaseName: string;

  constructor(
    executor: MysqlQueryExecutor,
    options: { databaseName: string; databaseLabel?: string; location?: string }
  ) {
    this.executor = executor;
    this.databaseName = options.databaseName;
    this.databaseLabel = options.databaseLabel ?? `mysql:${options.databaseName}`;
    this.databaseIdentity = fingerprintDatabase(`mysql:${options.location ?? ''}:${this.databaseName}`);
  }

  public quoteIdentifier(identifier: string): string {
    return quoteDialectIdentifier('mysql', identifier);
  }

  public formatPlaceholder(indexOneBased: number): string {
    return formatDialectPlaceholder('mysql', indexOneBased);
  }

  private async runControl(
    conn: Pick<MysqlConnectionLike, 'execute' | 'query'>,
    sql: string
  ): Promise<void> {
    if (typeof conn.query === 'function') {
      await conn.query(sql);
      return;
    }
    await conn.execute(sql);
  }

  private async withConnection<T>(
    fn: (conn: Pick<MysqlConnectionLike, 'execute' | 'query'>) => Promise<T>
  ): Promise<T> {
    if (typeof this.executor.getConnection === 'function') {
      const conn = await this.executor.getConnection();
      try {
        return await fn(conn);
      } finally {
        conn.release();
      }
    }
    return fn(this.executor);
  }

  public async introspect(): Promise<SchemaCatalog> {
    const [tableRowsRaw] = await this.executor.execute(
      `SELECT TABLE_NAME AS table_name, COALESCE(TABLE_ROWS, 0) AS row_count
       FROM information_schema.TABLES
       WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = 'BASE TABLE'
       ORDER BY TABLE_NAME ASC`,
      [this.databaseName]
    );
    const tableRows = Array.isArray(tableRowsRaw) ? tableRowsRaw : [];

    const [colRowsRaw] = await this.executor.execute(
      `SELECT TABLE_NAME AS table_name, COLUMN_NAME AS column_name, DATA_TYPE AS data_type,
              IS_NULLABLE AS is_nullable, COLUMN_KEY AS column_key, COLUMN_DEFAULT AS column_default
       FROM information_schema.COLUMNS
       WHERE TABLE_SCHEMA = ?
       ORDER BY TABLE_NAME ASC, ORDINAL_POSITION ASC`,
      [this.databaseName]
    );
    const colRows = Array.isArray(colRowsRaw) ? colRowsRaw : [];

    const [fkRowsRaw] = await this.executor.execute(
      `SELECT TABLE_NAME AS from_table, COLUMN_NAME AS from_column,
              REFERENCED_TABLE_NAME AS to_table, REFERENCED_COLUMN_NAME AS to_column
       FROM information_schema.KEY_COLUMN_USAGE
       WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME IS NOT NULL`,
      [this.databaseName]
    );
    const fkRows = Array.isArray(fkRowsRaw) ? fkRowsRaw : [];

    const fkMap = new Map<string, ForeignKeySchema[]>();
    for (const row of fkRows) {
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

    const colsByTable = new Map<string, ColumnSchema[]>();
    const pksByTable = new Map<string, string[]>();
    for (const row of colRows) {
      const tableName = String(row.table_name);
      const colName = String(row.column_name);
      const isPk = String(row.column_key ?? '').toUpperCase() === 'PRI';
      const cols = colsByTable.get(tableName) ?? [];
      cols.push({
        name: colName,
        type: String(row.data_type).toUpperCase(),
        nullable: String(row.is_nullable).toUpperCase() === 'YES',
        isPrimaryKey: isPk,
        defaultValue:
          row.column_default === null || row.column_default === undefined
            ? null
            : String(row.column_default),
      });
      colsByTable.set(tableName, cols);
      if (isPk) {
        const pks = pksByTable.get(tableName) ?? [];
        pks.push(colName);
        pksByTable.set(tableName, pks);
      }
    }

    const tables: TableSchema[] = tableRows.map((row) => {
      const name = String(row.table_name);
      return {
        name,
        columns: colsByTable.get(name) ?? [],
        primaryKeys: pksByTable.get(name) ?? [],
        foreignKeys: fkMap.get(name) ?? [],
        rowCount: Number(row.row_count ?? 0),
      };
    });

    return toSupportedCatalog({
      dialect: 'mysql',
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

    return this.withConnection(async (conn) => {
      await this.runControl(conn, `SET SESSION max_execution_time = ${Math.floor(timeoutMs)}`);
      await this.runControl(conn, 'SET TRANSACTION READ ONLY');
      await this.runControl(conn, 'START TRANSACTION');
      try {
        const [rowsRaw, fields] = await conn.execute(sql, params);
        await this.runControl(conn, 'COMMIT');
        const allRows = Array.isArray(rowsRaw) ? rowsRaw : [];
        const truncated = allRows.length > rowLimit;
        const rows = truncated ? allRows.slice(0, rowLimit) : allRows;
        const columns =
          fields?.map((f) => f.name) ?? (rows.length > 0 ? Object.keys(rows[0]) : []);
        return {
          columns,
          rows,
          durationMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
          truncated,
        };
      } catch (err) {
        await this.runControl(conn, 'ROLLBACK').catch(() => undefined);
        throw err;
      }
    });
  }

  public async explainRead(sql: string, params: unknown[] = []): Promise<string[]> {
    return this.withConnection(async (conn) => {
      await this.runControl(conn, 'SET TRANSACTION READ ONLY');
      await this.runControl(conn, 'START TRANSACTION');
      try {
        const [rowsRaw] = await conn.execute(`EXPLAIN FORMAT=TRADITIONAL ${sql}`, params);
        await this.runControl(conn, 'COMMIT');
        const rows = Array.isArray(rowsRaw) ? rowsRaw : [];
        return rows.map((r) => JSON.stringify(r));
      } catch (err) {
        await this.runControl(conn, 'ROLLBACK').catch(() => undefined);
        throw err;
      }
    });
  }

  public async executeApprovedWrite(
    sql: string,
    params: unknown[],
    options: ApprovedWriteOptions = {}
  ): Promise<WriteResult> {
    return this.withConnection(async (conn) => {
      await this.runControl(conn, 'START TRANSACTION');
      try {
        const [resRaw] = await conn.execute(sql, params);
        const header = !Array.isArray(resRaw) ? resRaw : {};
        const rowsAffected = Number(header.affectedRows ?? 0);
        if (
          typeof options.expectedAffectedRows === 'number' &&
          rowsAffected !== options.expectedAffectedRows
        ) {
          await this.runControl(conn, 'ROLLBACK');
          throw new Error(
            `Row-count drift detected: approved preview expected ${options.expectedAffectedRows} row(s), execution affected ${rowsAffected}. Transaction rolled back.`
          );
        }
        await this.runControl(conn, 'COMMIT');
        return {
          rowsAffected,
          lastInsertRowid: header.insertId,
        };
      } catch (err) {
        await this.runControl(conn, 'ROLLBACK').catch(() => undefined);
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
