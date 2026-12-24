import { fork, type ChildProcess } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { basename } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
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
  bindableScalar,
  fingerprintDatabase,
  formatDialectPlaceholder,
  isValidIdentifierShape,
  quoteDialectIdentifier,
  toSupportedCatalog,
} from './adapter.js';
import type { ReadProcessMessage, ReadProcessPayload } from './sqlite-read-process.js';

const MAX_CONCURRENT_READS = 4;
const READ_PROCESS_STARTUP_TIMEOUT_MS = 5000;

export class SqliteAdapter implements DatabaseAdapter {
  public readonly dialect = 'sqlite' as const;
  public readonly databaseLabel: string;
  public readonly databaseIdentity: string;
  private readonly dbPath: string;
  private readonly readDb: DatabaseSync;
  private readonly activeReads = new Set<ChildProcess>();
  private closed = false;

  constructor(dbPath: string, databaseLabel?: string) {
    this.dbPath = dbPath;
    this.databaseLabel = databaseLabel ?? `sqlite:${basename(dbPath)}`;
    this.readDb = new DatabaseSync(dbPath, { readOnly: true });
    this.databaseIdentity = fingerprintDatabase(`sqlite:${realpathSync(dbPath)}`);
    this.readDb.exec('PRAGMA busy_timeout = 5000;');
    this.readDb.exec('PRAGMA query_only = ON;');
  }

  public quoteIdentifier(identifier: string): string {
    return quoteDialectIdentifier('sqlite', identifier);
  }

  public formatPlaceholder(indexOneBased: number): string {
    return formatDialectPlaceholder('sqlite', indexOneBased);
  }

  public async introspect(): Promise<SchemaCatalog> {
    this.assertOpen();
    const tableRows = this.readDb
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC"
      )
      .all() as Array<{ name: string }>;

    const tables: TableSchema[] = [];

    for (const row of tableRows) {
      const tableName = String(row.name);
      if (!isValidIdentifierShape(tableName)) continue;
      const quoted = this.quoteIdentifier(tableName);

      const pragmaCols = this.readDb.prepare(`PRAGMA table_info(${quoted})`).all() as Array<{
        name: string;
        type: string;
        notnull: number;
        dflt_value: string | null;
        pk: number;
      }>;

      const columns: ColumnSchema[] = pragmaCols.map((c) => ({
        name: String(c.name),
        type: String(c.type || 'TEXT').toUpperCase(),
        nullable: Number(c.notnull) === 0,
        isPrimaryKey: Number(c.pk) > 0,
        defaultValue: c.dflt_value === null ? null : String(c.dflt_value),
      }));

      const primaryKeys = pragmaCols
        .filter((c) => Number(c.pk) > 0)
        .sort((a, b) => Number(a.pk) - Number(b.pk))
        .map((c) => String(c.name));

      const pragmaFks = this.readDb.prepare(`PRAGMA foreign_key_list(${quoted})`).all() as Array<{
        table: string;
        from: string;
        to: string | null;
      }>;

      const foreignKeys: ForeignKeySchema[] = pragmaFks.map((fk) => ({
        column: String(fk.from),
        referencedTable: String(fk.table),
        // SQLite reports null when the constraint omits the column, meaning the parent's primary key.
        referencedColumn: fk.to === null ? '' : String(fk.to),
      }));

      const countRow = this.readDb
        .prepare(`SELECT COUNT(*) AS count FROM ${quoted}`)
        .get() as { count: number };

      tables.push({
        name: tableName,
        columns,
        primaryKeys,
        foreignKeys,
        rowCount: Number(countRow.count),
      });
    }

    return toSupportedCatalog({
      dialect: 'sqlite',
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
    this.assertOpen();
    const rowLimit = Math.min(Math.max(1, options.rowLimit ?? 500), 500);
    const timeoutMs = Math.min(Math.max(50, options.timeoutMs ?? 2000), 10000);

    if (options.isolated) {
      return this.executeReadInProcess(sql, params.map(bindableScalar), rowLimit, timeoutMs);
    }

    const start = performance.now();
    const stmt = this.readDb.prepare(sql);
    const bound = params.map(bindableScalar) as SQLInputValue[];
    const rows: Array<Record<string, unknown>> = [];
    let truncated = false;

    for (const row of stmt.iterate(...bound)) {
      if (performance.now() - start > timeoutMs) {
        throw new Error(`Query exceeded statement timeout (${timeoutMs}ms)`);
      }
      if (rows.length >= rowLimit) {
        truncated = true;
        break;
      }
      rows.push({ ...(row as Record<string, unknown>) });
    }

    const columns =
      rows.length > 0
        ? Object.keys(rows[0])
        : stmt.columns().map((c) => c.name);

    return {
      columns,
      rows,
      durationMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
      truncated,
    };
  }

  private executeReadInProcess(
    sql: string,
    params: unknown[],
    rowLimit: number,
    timeoutMs: number
  ): Promise<QueryResult> {
    if (this.activeReads.size >= MAX_CONCURRENT_READS) {
      return Promise.reject(
        new Error(`Concurrent query limit (${MAX_CONCURRENT_READS}) reached; try again shortly.`)
      );
    }

    return new Promise<QueryResult>((resolve, reject) => {
      // Empty env: the child needs no configuration and must not inherit credentials.
      const child = fork(fileURLToPath(new URL('./sqlite-read-process.js', import.meta.url)), [], {
        env: {},
        execArgv: ['--no-warnings'],
        serialization: 'advanced',
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      });
      this.activeReads.add(child);

      const abort = (message: string) => {
        child.kill('SIGKILL');
        reject(new Error(message));
      };
      let timer = setTimeout(
        () => abort('Query process did not start in time.'),
        READ_PROCESS_STARTUP_TIMEOUT_MS
      );

      child.on('message', (msg: ReadProcessMessage) => {
        clearTimeout(timer);
        if (msg.type === 'started') {
          timer = setTimeout(
            () => abort(`Query exceeded statement timeout (${timeoutMs}ms)`),
            timeoutMs
          );
        } else if (msg.type === 'error') {
          reject(new Error(msg.error));
        } else {
          resolve({
            columns: msg.columns,
            rows: msg.rows,
            durationMs: msg.durationMs,
            truncated: msg.truncated,
          });
        }
      });
      child.once('error', (err) => {
        clearTimeout(timer);
        this.activeReads.delete(child);
        reject(err);
      });
      // The slot is released only when the process is gone, so killed queries cannot pile up.
      child.once('exit', (code) => {
        clearTimeout(timer);
        this.activeReads.delete(child);
        reject(new Error(`Query process exited without a result (code ${code})`));
      });

      const payload: ReadProcessPayload = { dbPath: this.dbPath, sql, params, rowLimit };
      child.send(payload, (err) => {
        if (err) abort(`Query process could not be reached: ${err.message}`);
      });
    });
  }

  public async explainRead(sql: string, params: unknown[] = []): Promise<string[]> {
    this.assertOpen();
    const stmt = this.readDb.prepare(`EXPLAIN QUERY PLAN ${sql}`);
    const bound = params.map(bindableScalar) as SQLInputValue[];
    const planRows = stmt.all(...bound) as Array<Record<string, unknown>>;
    return planRows.map((r) => {
      const detail = r.detail ?? r.DETAIL ?? Object.values(r).join(' ');
      return String(detail);
    });
  }

  public async executeApprovedWrite(
    sql: string,
    params: unknown[],
    options: ApprovedWriteOptions = {}
  ): Promise<WriteResult> {
    this.assertOpen();
    const writeDb = new DatabaseSync(this.dbPath, { readOnly: false });
    try {
      writeDb.exec('PRAGMA busy_timeout = 5000;');
      writeDb.exec('PRAGMA foreign_keys = ON;');
      writeDb.exec('BEGIN IMMEDIATE;');
      const stmt = writeDb.prepare(sql);
      const bound = params.map(bindableScalar) as SQLInputValue[];
      const info = stmt.run(...bound);
      const rowsAffected = Number(info.changes);

      if (
        typeof options.expectedAffectedRows === 'number' &&
        rowsAffected !== options.expectedAffectedRows
      ) {
        writeDb.exec('ROLLBACK;');
        throw new Error(
          `Row-count drift detected: approved preview expected ${options.expectedAffectedRows} row(s), execution affected ${rowsAffected}. Transaction rolled back.`
        );
      }

      writeDb.exec('COMMIT;');
      return {
        rowsAffected,
        lastInsertRowid:
          info.lastInsertRowid !== undefined ? Number(info.lastInsertRowid) : undefined,
      };
    } catch (err) {
      try {
        writeDb.exec('ROLLBACK;');
      } catch {
        // already rolled back
      }
      throw err;
    } finally {
      writeDb.close();
    }
  }

  public async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      for (const child of this.activeReads) child.kill('SIGKILL');
      this.readDb.close();
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error('SqliteAdapter is closed');
    }
  }
}
