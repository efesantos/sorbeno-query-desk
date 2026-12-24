import { createHash } from 'node:crypto';
import type { DbDialect, QueryResult, SchemaCatalog, TableSchema, WriteResult } from '../types.js';

export interface ReadExecutionOptions {
  rowLimit?: number;
  timeoutMs?: number;
  isolated?: boolean;
}

export interface ApprovedWriteOptions {
  expectedAffectedRows?: number;
}

export interface DatabaseAdapter {
  readonly dialect: DbDialect;
  readonly databaseLabel: string;
  /** Opaque fingerprint of the physical database, bound into every approval. */
  readonly databaseIdentity: string;
  introspect(): Promise<SchemaCatalog>;
  executeRead(sql: string, params?: unknown[], options?: ReadExecutionOptions): Promise<QueryResult>;
  explainRead(sql: string, params?: unknown[]): Promise<string[]>;
  executeApprovedWrite(
    sql: string,
    params: unknown[],
    options?: ApprovedWriteOptions
  ): Promise<WriteResult>;
  quoteIdentifier(identifier: string): string;
  formatPlaceholder(indexOneBased: number): string;
  close(): Promise<void>;
}

const SAFE_IDENT_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function isValidIdentifierShape(identifier: string): boolean {
  return SAFE_IDENT_REGEX.test(identifier);
}

export function fingerprintDatabase(location: string): string {
  return createHash('sha256').update(location).digest('hex');
}

/** SQLite has no boolean type and node:sqlite refuses to bind one. */
export function bindableScalar(value: unknown): unknown {
  return typeof value === 'boolean' ? Number(value) : value;
}

/**
 * Drops tables and columns whose names fall outside the identifier allowlist shape, then keeps only
 * foreign keys whose both ends survive. Row-level policy fails closed when a dropped key was the
 * only path to a region.
 */
export function toSupportedCatalog(catalog: SchemaCatalog): SchemaCatalog {
  const tables = catalog.tables
    .filter((t) => isValidIdentifierShape(t.name))
    .map((t) => ({
      ...t,
      columns: t.columns.filter((c) => isValidIdentifierShape(c.name)),
    }))
    .filter((t) => t.columns.length > 0);

  const sameName = (a: string, b: string) =>
    a === b || (catalog.dialect === 'sqlite' && a.toLowerCase() === b.toLowerCase());

  for (const table of tables) {
    table.primaryKeys = table.primaryKeys.filter(isValidIdentifierShape);
    table.foreignKeys = table.foreignKeys.flatMap((fk) => {
      const column = table.columns.find((c) => sameName(c.name, fk.column));
      const parent = tables.find((t) => sameName(t.name, fk.referencedTable));
      const parentColumnName = fk.referencedColumn || parent?.primaryKeys[0] || '';
      const parentColumn = parent?.columns.find((c) => sameName(c.name, parentColumnName));
      return column && parent && parentColumn
        ? [{ column: column.name, referencedTable: parent.name, referencedColumn: parentColumn.name }]
        : [];
    });
  }

  return {
    ...catalog,
    tables,
    relationships: tables.flatMap((t) =>
      t.foreignKeys.map((fk) => ({
        fromTable: t.name,
        fromColumn: fk.column,
        toTable: fk.referencedTable,
        toColumn: fk.referencedColumn,
      }))
    ),
  };
}

export function getTableOrThrow(catalog: SchemaCatalog, tableName: string): TableSchema {
  if (!isValidIdentifierShape(tableName)) {
    throw new Error(`Invalid table identifier: ${tableName}`);
  }
  const table = catalog.tables.find((t) => t.name === tableName);
  if (!table) {
    throw new Error(`Table not in introspected schema allowlist: ${tableName}`);
  }
  return table;
}

export function assertColumnAllowed(table: TableSchema, columnName: string): void {
  if (!isValidIdentifierShape(columnName)) {
    throw new Error(`Invalid column identifier: ${columnName}`);
  }
  const exists = table.columns.some((c) => c.name === columnName);
  if (!exists) {
    throw new Error(`Column not in introspected schema allowlist: ${table.name}.${columnName}`);
  }
}

export function quoteDialectIdentifier(dialect: DbDialect, identifier: string): string {
  if (!isValidIdentifierShape(identifier)) {
    throw new Error(`Unsafe identifier rejected before quoting: ${identifier}`);
  }
  if (dialect === 'mysql') {
    return `\`${identifier}\``;
  }
  return `"${identifier}"`;
}

export function formatDialectPlaceholder(dialect: DbDialect, indexOneBased: number): string {
  if (dialect === 'postgres') {
    return `$${indexOneBased}`;
  }
  return '?';
}

export function convertQuestionPlaceholders(dialect: DbDialect, sql: string): string {
  if (dialect !== 'postgres') {
    return sql;
  }
  let index = 0;
  let inSingle = false;
  let inDouble = false;
  let out = '';
  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
    } else if (ch === '?' && !inSingle && !inDouble) {
      index += 1;
      out += `$${index}`;
    } else {
      out += ch;
    }
  }
  return out;
}
