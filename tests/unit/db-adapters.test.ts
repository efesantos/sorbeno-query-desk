import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { PostgresAdapter, type PostgresQueryExecutor } from '../../src/db/postgres-adapter.js';
import { MysqlAdapter, type MysqlQueryExecutor } from '../../src/db/mysql-adapter.js';
import {
  assertColumnAllowed,
  getTableOrThrow,
  quoteDialectIdentifier,
} from '../../src/db/adapter.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

test('seedDemoDatabase creates 7 deterministic tables with @example.com emails and is idempotent', async () => {
  const dir = makeTempDir('seed');
  const dbPath = resolve(dir, 'demo.sqlite');
  try {
    const first = seedDemoDatabase(dbPath, { overwrite: true });
    assert.equal(first.seeded, true);
    assert.equal(first.tableCounts.regions, 2);
    assert.equal(first.tableCounts.properties, 6);
    assert.equal(first.tableCounts.units, 12);
    assert.equal(first.tableCounts.tenants, 9);
    assert.equal(first.tableCounts.leases, 9);
    assert.equal(first.tableCounts.maintenance_tickets, 12);
    assert.equal(first.tableCounts.rent_invoices, 54);

    const second = seedDemoDatabase(dbPath, { overwrite: false });
    assert.equal(second.seeded, false);
    assert.deepEqual(second.tableCounts, first.tableCounts);

    const adapter = new SqliteAdapter(dbPath);
    const emails = await adapter.executeRead('SELECT contact_email FROM tenants');
    assert.equal(emails.rows.length, 9);
    for (const row of emails.rows) {
      assert.match(String(row.contact_email), /@example\.com$/);
    }
    await adapter.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('SqliteAdapter introspects schema, blocks writes on read connection, explains reads, and preempts slow queries', async () => {
  const dir = makeTempDir('sqlite-adapter');
  const dbPath = resolve(dir, 'demo.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });
  const adapter = new SqliteAdapter(dbPath);

  try {
    const catalog = await adapter.introspect();
    assert.equal(catalog.dialect, 'sqlite');
    assert.equal(catalog.tables.length, 7);
    assert.ok(catalog.relationships.length >= 7);

    const leases = getTableOrThrow(catalog, 'leases');
    assert.deepEqual(leases.primaryKeys, ['id']);
    assert.equal(leases.foreignKeys.length, 2);

    // Read-only SQLite connection blocks direct write SQL
    await assert.rejects(
      () => adapter.executeRead("DELETE FROM properties WHERE id = 1"),
      /readonly|attempt to write/i
    );

    // EXPLAIN QUERY PLAN returns plan lines
    const plan = await adapter.explainRead('SELECT id, name FROM properties WHERE region_id = ?', [1]);
    assert.ok(plan.length > 0);

    // Preemptible worker-thread execution succeeds for normal query
    const isoOk = await adapter.executeRead('SELECT id, name FROM properties ORDER BY id ASC', [], {
      isolated: true,
      timeoutMs: 2000,
    });
    assert.equal(isoOk.rows.length, 6);

    // Preemptible worker-thread execution aborts slow runaway query without blocking main loop
    await assert.rejects(
      () =>
        adapter.executeRead(
          'WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000) SELECT COUNT(*) FROM cnt',
          [],
          { isolated: true, timeoutMs: 80 }
        ),
      /timeout/i
    );

    // Identifier allowlist rejects SQL injection payloads
    assert.throws(() => getTableOrThrow(catalog, 'properties; DROP TABLE properties;--'));
    assert.throws(() => assertColumnAllowed(leases, 'id" OR 1=1--'));
    assert.throws(() => quoteDialectIdentifier('sqlite', 'bad;ident'));
  } finally {
    await adapter.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('PostgresAdapter contract test verifies introspection, single-client checkout, $1 placeholders, quoting, and write rollback', async () => {
  const executed: Array<{ via: 'pool' | 'client'; text: string; values?: unknown[] }> = [];
  let releasedCount = 0;
  let nextRowCount = 1;

  const runQuery = async (via: 'pool' | 'client', text: string, values?: unknown[]) => {
    executed.push({ via, text, values });
    if (text.includes('information_schema.tables')) {
      return { rows: [{ table_name: 'accounts' }, { table_name: 'orders' }] };
    }
    if (text.includes('information_schema.columns')) {
      return {
        rows: [
          { table_name: 'accounts', column_name: 'id', data_type: 'integer', is_nullable: 'NO', column_default: null },
          { table_name: 'accounts', column_name: 'name', data_type: 'text', is_nullable: 'NO', column_default: null },
          { table_name: 'orders', column_name: 'id', data_type: 'integer', is_nullable: 'NO', column_default: null },
          { table_name: 'orders', column_name: 'account_id', data_type: 'integer', is_nullable: 'NO', column_default: null },
        ],
      };
    }
    if (text.includes("constraint_type = 'PRIMARY KEY'")) {
      return { rows: [{ table_name: 'accounts', column_name: 'id' }, { table_name: 'orders', column_name: 'id' }] };
    }
    if (text.includes("constraint_type = 'FOREIGN KEY'")) {
      return { rows: [{ from_table: 'orders', from_column: 'account_id', to_table: 'accounts', to_column: 'id' }] };
    }
    if (text.includes('pg_class')) {
      return { rows: [{ table_name: 'accounts', row_count: 10 }, { table_name: 'orders', row_count: 25 }] };
    }
    if (text.startsWith('EXPLAIN')) {
      return { rows: [{ 'QUERY PLAN': 'Seq Scan on accounts' }] };
    }
    if (text.startsWith('SELECT')) {
      return { rows: [{ id: 1, name: 'Acme' }], fields: [{ name: 'id' }, { name: 'name' }] };
    }
    return { rows: [], rowCount: nextRowCount };
  };

  const fakeExecutor: PostgresQueryExecutor = {
    query: (text, values) => runQuery('pool', text, values),
    async connect() {
      return {
        query: (text, values) => runQuery('client', text, values),
        release() {
          releasedCount += 1;
        },
      };
    },
  };

  const pg = new PostgresAdapter(fakeExecutor, { schemaName: 'public' });
  assert.equal(pg.quoteIdentifier('accounts'), '"accounts"');
  assert.throws(() => pg.quoteIdentifier('accounts; DROP TABLE accounts'));
  assert.equal(pg.formatPlaceholder(2), '$2');

  const catalog = await pg.introspect();
  assert.equal(catalog.dialect, 'postgres');
  assert.equal(catalog.tables.length, 2);
  assert.equal(catalog.relationships.length, 1);

  const readRes = await pg.executeRead('SELECT id, name FROM "accounts" WHERE id = ? AND name = ?', [1, 'Acme'], {
    timeoutMs: 1500,
  });
  assert.equal(readRes.rows.length, 1);
  assert.ok(executed.some((e) => e.via === 'client' && e.text === 'BEGIN TRANSACTION READ ONLY'));
  assert.ok(executed.some((e) => e.via === 'client' && e.text === 'SET LOCAL statement_timeout = 1500'));
  assert.ok(executed.some((e) => e.via === 'client' && e.text.includes('WHERE id = $1 AND name = $2')));

  const plan = await pg.explainRead('SELECT id FROM "accounts" WHERE id = ?', [1]);
  assert.deepEqual(plan, ['Seq Scan on accounts']);

  const okWrite = await pg.executeApprovedWrite('UPDATE "accounts" SET "name" = ? WHERE "id" = ?', ['Beta', 1], {
    expectedAffectedRows: 1,
  });
  assert.equal(okWrite.rowsAffected, 1);

  nextRowCount = 3;
  await assert.rejects(
    () =>
      pg.executeApprovedWrite('UPDATE "accounts" SET "name" = ? WHERE "id" = ?', ['Beta', 1], {
        expectedAffectedRows: 1,
      }),
    /Row-count drift/i
  );
  assert.ok(executed.some((e) => e.via === 'client' && e.text === 'ROLLBACK'));
  assert.equal(releasedCount, 4);
});

test('MysqlAdapter contract test verifies introspection, single-connection checkout, query() tx control, quoting, and write rollback', async () => {
  const executed: Array<{ via: 'pool' | 'conn-query' | 'conn-exec'; sql: string; params?: unknown[] }> = [];
  let releasedCount = 0;
  let nextAffected = 1;

  const runExec = async (via: 'pool' | 'conn-exec', sql: string, params?: unknown[]): Promise<[Array<Record<string, unknown>> | { affectedRows?: number; insertId?: number }, Array<{ name: string }>?]> => {
    executed.push({ via, sql, params });
    if (sql.includes('information_schema.TABLES')) {
      return [[{ table_name: 'sites', row_count: 4 }], undefined];
    }
    if (sql.includes('information_schema.COLUMNS')) {
      return [[
        { table_name: 'sites', column_name: 'id', data_type: 'int', is_nullable: 'NO', column_key: 'PRI', column_default: null },
        { table_name: 'sites', column_name: 'city', data_type: 'varchar', is_nullable: 'NO', column_key: '', column_default: null },
      ], undefined];
    }
    if (sql.includes('information_schema.KEY_COLUMN_USAGE')) {
      return [[], undefined];
    }
    if (sql.startsWith('EXPLAIN')) {
      return [[{ id: 1, table: 'sites', type: 'ALL' }], undefined];
    }
    if (sql.startsWith('SELECT')) {
      return [[{ id: 1, city: 'Lisbon' }], [{ name: 'id' }, { name: 'city' }]];
    }
    return [{ affectedRows: nextAffected }, undefined];
  };

  const fakeExecutor: MysqlQueryExecutor = {
    execute: (sql, params) => runExec('pool', sql, params),
    async getConnection() {
      return {
        execute: (sql, params) => runExec('conn-exec', sql, params),
        async query(sql, params) {
          executed.push({ via: 'conn-query', sql, params });
          return [[], undefined];
        },
        release() {
          releasedCount += 1;
        },
      };
    },
  };

  const mysql = new MysqlAdapter(fakeExecutor, { databaseName: 'ops_demo' });
  assert.equal(mysql.quoteIdentifier('sites'), '`sites`');
  assert.throws(() => mysql.quoteIdentifier('sites` OR 1=1'));
  assert.equal(mysql.formatPlaceholder(1), '?');

  const catalog = await mysql.introspect();
  assert.equal(catalog.dialect, 'mysql');
  assert.equal(catalog.tables.length, 1);
  assert.deepEqual(catalog.tables[0].primaryKeys, ['id']);

  const readRes = await mysql.executeRead('SELECT id, city FROM `sites` WHERE id = ?', [1], {
    timeoutMs: 1200,
  });
  assert.equal(readRes.rows.length, 1);
  assert.ok(executed.some((e) => e.via === 'conn-query' && e.sql === 'SET TRANSACTION READ ONLY'));
  assert.ok(executed.some((e) => e.via === 'conn-query' && e.sql === 'SET SESSION max_execution_time = 1200'));

  const plan = await mysql.explainRead('SELECT id FROM `sites` WHERE id = ?', [1]);
  assert.ok(plan[0].includes('sites'));

  const okWrite = await mysql.executeApprovedWrite('UPDATE `sites` SET `city` = ? WHERE `id` = ?', ['Porto', 1], {
    expectedAffectedRows: 1,
  });
  assert.equal(okWrite.rowsAffected, 1);

  nextAffected = 4;
  await assert.rejects(
    () =>
      mysql.executeApprovedWrite('UPDATE `sites` SET `city` = ? WHERE `id` = ?', ['Porto', 1], {
        expectedAffectedRows: 1,
      }),
    /Row-count drift/i
  );
  assert.ok(executed.some((e) => e.via === 'conn-query' && e.sql === 'ROLLBACK'));
  assert.equal(releasedCount, 4);
});
