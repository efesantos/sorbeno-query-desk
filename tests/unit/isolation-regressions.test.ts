import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqlAnalyst } from '../../src/analyst/nl-sql.js';
import { DashboardEngine } from '../../src/bi/dashboard.js';
import { createConfiguredAdapter } from '../../src/db/configure.js';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { validateAndWrapReadSql } from '../../src/governance/guardrails.js';
import { validatePrincipal } from '../../src/governance/policy.js';
import { GovernanceStore } from '../../src/governance/store.js';
import { createQueryDeskServer } from '../../src/server/app.js';
import type { DbDialect, PrincipalContext } from '../../src/types.js';

const admin = validatePrincipal('admin');
const regionOne = validatePrincipal('regional_manager', 1);
const byokOff = { enabled: false, endpoint: null, apiKey: null, timeoutMs: 1000, maxResponseBytes: 1000 };

async function withWorkspace(
  fn: (ws: { dir: string; adapter: SqliteAdapter; store: GovernanceStore }) => Promise<void>
): Promise<void> {
  const dir = resolve(`test-results/tmp/isolation-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  seedDemoDatabase(resolve(dir, 'demo.sqlite'));
  const adapter = new SqliteAdapter(resolve(dir, 'demo.sqlite'));
  const store = new GovernanceStore(resolve(dir, 'state.sqlite'));
  try {
    await fn({ dir, adapter, store });
  } finally {
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test('Custom SQL cannot read a raw table through IN, TABLE, or VALUES operands', async () => {
  await withWorkspace(async ({ adapter }) => {
    const catalog = await adapter.introspect();
    const check = (sql: string, principal: PrincipalContext = regionOne, dialect: DbDialect = 'sqlite') =>
      validateAndWrapReadSql(sql, [], catalog, principal, dialect);

    assert.throws(() => check('SELECT id FROM regions WHERE (1, 2, 3, 4, 5, 6, 7) IN tenants'), /IN must be followed/);
    assert.throws(() => check('SELECT id FROM regions WHERE id NOT IN "tenants"'), /IN must be followed/);
    assert.throws(() => check('SELECT id FROM regions WHERE id IN (TABLE tenants)', regionOne, 'postgres'), /TABLE/);
    assert.throws(() => check('SELECT id FROM regions WHERE id IN (VALUES (1))'), /VALUES/);
    assert.throws(() => check('SELECT id AS "a\\" FROM regions', regionOne, 'mysql'), /Quoted identifiers/);
    assert.throws(() => check('SELECT u.id FROM units u JOIN leases l'), /ON or USING/);

    check('SELECT id AS "Region Id" FROM regions WHERE id IN (1, 2) GROUP BY (id)');
    check('SELECT u.id FROM units u JOIN leases l ON l.unit_id = u.id');
  });
});

test('A timed-out query is really stopped and its concurrency slot is released', async () => {
  await withWorkspace(async ({ dir, adapter }) => {
    const raw = new DatabaseSync(resolve(dir, 'demo.sqlite'));
    raw.exec(`CREATE TABLE n (id INTEGER PRIMARY KEY);
      WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3000) INSERT INTO n SELECT x FROM c;`);
    raw.close();
    const runaway = 'SELECT COUNT(*) FROM n a JOIN n b ON 1 = 1 JOIN n c ON a.id + b.id + c.id > 0';
    const isolated = { isolated: true, timeoutMs: 100 };

    const results = await Promise.allSettled(
      Array.from({ length: 5 }, () => adapter.executeRead(runaway, [], isolated))
    );
    const messages = results.map((r) => (r.status === 'rejected' ? String(r.reason) : 'fulfilled'));
    assert.equal(messages.filter((m) => /statement timeout/.test(m)).length, 4);
    assert.equal(messages.filter((m) => /Concurrent query limit/.test(m)).length, 1);

    // Slots only free up when the operating system reports the processes gone.
    const deadline = Date.now() + 5000;
    for (;;) {
      try {
        const ok = await adapter.executeRead('SELECT COUNT(*) AS n FROM n', [], { isolated: true });
        assert.equal(ok.rows[0].n, 3000);
        break;
      } catch (err) {
        if (Date.now() > deadline) throw err;
        await new Promise((r) => setTimeout(r, 50));
      }
    }
  });
});

test('An approval is bound to the database it was previewed against', async () => {
  await withWorkspace(async ({ dir, adapter, store }) => {
    const catalog = await adapter.introspect();
    seedDemoDatabase(resolve(dir, 'other.sqlite'));
    const other = new SqliteAdapter(resolve(dir, 'other.sqlite'));
    try {
      const proposal = await store.proposeMutation(
        { table: 'units', operation: 'update', where: { id: 1 }, values: { occupancy_status: 'vacant' }, reason: 'Binding check' },
        admin,
        catalog,
        adapter
      );
      store.approveMutation(proposal.id, admin);
      await assert.rejects(() => store.executeApprovedMutation(proposal.id, admin, other), /different database/);
      assert.equal((await other.executeRead('SELECT occupancy_status AS s FROM units WHERE id = 1')).rows[0].s, 'occupied');
      assert.equal((await store.executeApprovedMutation(proposal.id, admin, adapter)).status, 'executed');
    } finally {
      await other.close();
    }
  });
});

test('Mutation values accept booleans and reject nested objects', async () => {
  await withWorkspace(async ({ adapter, store }) => {
    const catalog = await adapter.introspect();
    const propose = (value: unknown) =>
      store.proposeMutation(
        { table: 'units', operation: 'update', where: { id: 1 }, values: { floor_area_sqm: value as number }, reason: 'Type check' },
        admin,
        catalog,
        adapter
      );
    await assert.rejects(() => propose({ nested: 1 }), /must be a string, number, boolean, or null/);
    const accepted = await propose(true as unknown as number);
    assert.equal((await store.approveAndExecuteMutation(accepted.id, admin, adapter)).status, 'executed');
  });
});

test('Natural-language totals never count a row twice', async () => {
  await withWorkspace(async ({ adapter, store }) => {
    const catalog = await adapter.introspect();
    const analyst = new SqlAnalyst(adapter, store, byokOff);
    const ask = (question: string) =>
      analyst.executeQuery({ mode: 'natural_language', question }, catalog, admin).then((r) => r.rows);
    const sql = async (query: string) => (await adapter.executeRead(query)).rows;

    const byClass = await ask('total monthly rent by asset class');
    assert.deepEqual(
      byClass.map((r) => [r.asset_class, r.sum_monthly_rent_eur]),
      (
        await sql(`SELECT p.asset_class AS c, SUM(u.monthly_rent_eur) AS t FROM units u
                   JOIN properties p ON p.id = u.property_id GROUP BY 1 ORDER BY 2 DESC`)
      ).map((r) => [r.c, r.t])
    );
    assert.equal((await ask('total monthly rent'))[0].sum_monthly_rent_eur, 128630);
    assert.equal((await ask('average monthly rent'))[0].avg_monthly_rent_eur, 10719.17);

    const bySector = await ask('monthly rent by sector');
    assert.equal(bySector.reduce((sum, r) => sum + Number(r.sum_monthly_rent_eur), 0), 102440);

    // Joins that would multiply rows are refused instead of answered wrongly.
    await assert.rejects(() => ask('total valuation by occupancy status'), /more than once/);
    await assert.rejects(() => ask('how many units by lease status'), /more than once/);
    await assert.rejects(() => ask('total valuation of open maintenance tickets'), /Cannot combine/);
  });
});

test('Schemas with unusual names, implicit foreign keys, and unscoped tables still load', async () => {
  await withWorkspace(async ({ dir }) => {
    const raw = new DatabaseSync(resolve(dir, 'custom.sqlite'));
    raw.exec(`CREATE TABLE sites (id INTEGER PRIMARY KEY, region_id INTEGER, "floor area" REAL);
      CREATE TABLE visits (id INTEGER PRIMARY KEY, site_id INTEGER REFERENCES Sites, cost REAL);
      CREATE TABLE "order items" (id INTEGER PRIMARY KEY);
      CREATE TABLE currencies (id INTEGER PRIMARY KEY, code TEXT);
      INSERT INTO sites VALUES (1, 1, 5), (2, 2, 6);
      INSERT INTO visits VALUES (1, 1, 10), (2, 2, 20);`);
    raw.close();
    const adapter = new SqliteAdapter(resolve(dir, 'custom.sqlite'));
    try {
      const catalog = await adapter.introspect();
      assert.deepEqual(catalog.tables.map((t) => t.name), ['currencies', 'sites', 'visits']);
      assert.deepEqual(catalog.tables[1].columns.map((c) => c.name), ['id', 'region_id']);
      assert.deepEqual(catalog.tables[2].foreignKeys, [
        { column: 'site_id', referencedTable: 'sites', referencedColumn: 'id' },
      ]);

      const model = await new DashboardEngine(adapter).buildDashboard(catalog, regionOne);
      assert.deepEqual(model.hiddenTables, ['currencies']);
      assert.equal(model.kpis.find((k) => k.id === 'visits_cost_sum')?.value, 10);
    } finally {
      await adapter.close();
    }
  });
});

test('A mistyped SQLite path fails instead of serving synthetic data', async () => {
  const path = resolve(`test-results/tmp/missing-${randomUUID()}.sqlite`);
  await assert.rejects(() => createConfiguredAdapter({ QUERY_DESK_SQLITE_PATH: path }), /not found/);
  assert.equal(existsSync(path), false);
  await assert.rejects(() => createConfiguredAdapter({ QUERY_DESK_DB_DIALECT: 'postgres' }), /QUERY_DESK_DATABASE_URL is required/);
});

test('With role switching disabled the web API serves its fixed read-only role', async () => {
  await withWorkspace(async ({ adapter, store }) => {
    const app = await createQueryDeskServer({ adapter, store, port: 0, allowHeaderRoleSwitch: false, byokConfig: byokOff });
    try {
      const res = await fetch(`${app.url}/api/workspace`);
      const body = (await res.json()) as { roleSwitchEnabled: boolean; principal: { role: string } };
      assert.equal(res.status, 200);
      assert.equal(body.roleSwitchEnabled, false);
      assert.equal(body.principal.role, 'executive');
    } finally {
      await app.close();
    }
  });
});
