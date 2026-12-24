import { existsSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import type { DatabaseAdapter } from './adapter.js';
import { MysqlAdapter, type MysqlQueryExecutor } from './mysql-adapter.js';
import { PostgresAdapter, type PostgresQueryExecutor } from './postgres-adapter.js';
import { seedDemoDatabase } from './seed-demo.js';
import { SqliteAdapter } from './sqlite-adapter.js';

const DEMO_DATABASE_FILE = 'demo-portfolio.sqlite';

function openSqlite(path: string): SqliteAdapter {
  const dbPath = resolve(path);
  if (!existsSync(dbPath)) {
    // Only the demo file is ever created. A mistyped path must not silently serve synthetic data.
    if (basename(dbPath) !== DEMO_DATABASE_FILE) {
      throw new Error(`SQLite database not found: ${dbPath}`);
    }
    seedDemoDatabase(dbPath, { overwrite: false });
  }
  return new SqliteAdapter(dbPath);
}

async function importDriver<T>(moduleName: string, packageName: string): Promise<T> {
  try {
    return (await import(moduleName)) as T;
  } catch {
    throw new Error(`Optional driver "${packageName}" is not installed. Run "npm install ${packageName}".`);
  }
}

function requireDatabaseUrl(env: NodeJS.ProcessEnv, dialect: string): URL {
  const raw = env.QUERY_DESK_DATABASE_URL?.trim();
  if (!raw) throw new Error(`QUERY_DESK_DATABASE_URL is required when QUERY_DESK_DB_DIALECT=${dialect}.`);
  if (!URL.canParse(raw)) throw new Error('QUERY_DESK_DATABASE_URL is not a valid URL.');
  return new URL(raw);
}

/** Opens the database selected by QUERY_DESK_* settings, shared by the web server and the stdio MCP server. */
export async function createConfiguredAdapter(env: NodeJS.ProcessEnv): Promise<DatabaseAdapter> {
  const dialect = String(env.QUERY_DESK_DB_DIALECT ?? 'sqlite').trim().toLowerCase();

  if (dialect === 'sqlite') {
    return openSqlite(env.QUERY_DESK_SQLITE_PATH ?? `./data/${DEMO_DATABASE_FILE}`);
  }

  if (dialect === 'postgres') {
    const url = requireDatabaseUrl(env, dialect);
    const { Pool } = await importDriver<{
      Pool: new (cfg: { connectionString: string }) => PostgresQueryExecutor & {
        on(event: 'error', listener: (err: Error) => void): void;
      };
    }>('pg', 'pg');
    const pool = new Pool({ connectionString: url.href });
    // pg emits this when an idle connection drops; without a listener the process would crash.
    pool.on('error', () => process.stderr.write('Postgres: an idle connection was lost.\n'));
    const schemaName = env.QUERY_DESK_PG_SCHEMA?.trim() || 'public';
    return new PostgresAdapter(pool, { schemaName, location: url.host + url.pathname });
  }

  if (dialect === 'mysql') {
    const url = requireDatabaseUrl(env, dialect);
    const databaseName = decodeURIComponent(url.pathname.replace(/^\//, ''));
    if (!databaseName) throw new Error('QUERY_DESK_DATABASE_URL must include the MySQL database name.');
    const { createPool } = await importDriver<{ createPool: (uri: string) => MysqlQueryExecutor }>(
      'mysql2/promise',
      'mysql2'
    );
    return new MysqlAdapter(createPool(url.href), { databaseName, location: url.host });
  }

  throw new Error(`Unsupported QUERY_DESK_DB_DIALECT "${dialect}". Use sqlite, postgres, or mysql.`);
}
