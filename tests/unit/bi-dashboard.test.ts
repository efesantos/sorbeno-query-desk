import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { validatePrincipal } from '../../src/governance/policy.js';
import { DashboardEngine } from '../../src/bi/dashboard.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

test('DashboardEngine generates KPIs, time-series, and category breakdowns scoped by RBAC and RLS', async () => {
  const dir = makeTempDir('bi');
  const dbPath = resolve(dir, 'demo.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });
  const adapter = new SqliteAdapter(dbPath);
  const engine = new DashboardEngine(adapter);

  try {
    const catalog = await adapter.introspect();
    const execDash = await engine.buildDashboard(catalog, validatePrincipal('executive'));
    const r1Dash = await engine.buildDashboard(catalog, validatePrincipal('regional_manager', 1));
    const analystDash = await engine.buildDashboard(catalog, validatePrincipal('analyst'));

    assert.ok(execDash.kpis.length >= 4);
    assert.ok(execDash.timeSeries.length >= 1);
    assert.ok(execDash.categoryBreakdowns.length >= 1);
    assert.match(execDash.disclaimer, /Informational analytics only/i);

    const execPropVal = execDash.kpis.find((k) => k.id === 'properties_valuation_eur_sum')!;
    const r1PropVal = r1Dash.kpis.find((k) => k.id === 'properties_valuation_eur_sum')!;
    assert.equal(execPropVal.value, 80500000);
    assert.equal(r1PropVal.value, 44600000);
    assert.ok(r1PropVal.value < execPropVal.value);

    const tenantsCov = analystDash.entityCoverage.find((e) => e.table === 'tenants')!;
    assert.deepEqual(tenantsCov.restrictedColumns.sort(), ['contact_email', 'phone']);
  } finally {
    await adapter.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('DashboardEngine auto-generates widgets for an arbitrary custom 2-table schema', async () => {
  const dir = makeTempDir('bi-custom');
  const dbPath = resolve(dir, 'custom.sqlite');
  const raw = new DatabaseSync(dbPath);
  raw.exec(`
    CREATE TABLE departments (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE expenses (id INTEGER PRIMARY KEY, department_id INTEGER NOT NULL REFERENCES departments(id), category TEXT NOT NULL, amount_eur REAL NOT NULL, incurred_on TEXT NOT NULL);
    INSERT INTO departments VALUES (1, 'Engineering'), (2, 'Operations');
    INSERT INTO expenses VALUES
      (1, 1, 'cloud', 1200, '2026-08-05'),
      (2, 1, 'software', 450, '2026-09-10'),
      (3, 2, 'travel', 800, '2026-09-14');
  `);
  raw.close();

  const adapter = new SqliteAdapter(dbPath);
  const engine = new DashboardEngine(adapter);
  try {
    const catalog = await adapter.introspect();
    const dash = await engine.buildDashboard(catalog, validatePrincipal('executive'));
    assert.ok(dash.kpis.some((k) => k.sourceTable === 'expenses' && k.value === 2450));
    assert.ok(dash.timeSeries.some((t) => t.table === 'expenses' && t.points.length === 2));
    assert.ok(dash.categoryBreakdowns.some((c) => c.table === 'expenses' && c.slices.length === 3));
  } finally {
    await adapter.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
