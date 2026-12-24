import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import {
  PolicyError,
  assertCanApproveMutation,
  assertCanProposeMutation,
  assertColumnReadable,
  getAllowedColumns,
  validatePrincipal,
} from '../../src/governance/policy.js';
import {
  GuardrailError,
  MAX_ROW_LIMIT,
  clampRowLimit,
  validateAndWrapReadSql,
} from '../../src/governance/guardrails.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

test('Principal validation fails closed on invalid roles and missing regional_manager region_id', () => {
  assert.deepEqual(validatePrincipal(undefined, undefined), { role: 'executive', regionId: undefined });
  assert.throws(() => validatePrincipal('superadmin'), PolicyError);
  assert.throws(() => validatePrincipal('regional_manager', undefined), PolicyError);
  assert.throws(() => validatePrincipal('regional_manager', '0'), PolicyError);
  assert.throws(() => validatePrincipal('regional_manager', '-2'), PolicyError);
  assert.throws(() => validatePrincipal('regional_manager', 'abc'), PolicyError);
  assert.deepEqual(validatePrincipal('regional_manager', '1'), { role: 'regional_manager', regionId: 1 });
});

test('Relational RLS isolates child tables and defeats WHERE ... OR 1=1 in custom SQL', async () => {
  const dir = makeTempDir('rls');
  const dbPath = resolve(dir, 'demo.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });
  const adapter = new SqliteAdapter(dbPath);

  try {
    const catalog = await adapter.introspect();
    const r1 = validatePrincipal('regional_manager', 1);

    // Direct table with OR 1=1 bypass attempt
    const propGuarded = validateAndWrapReadSql(
      'SELECT id, region_id, name FROM properties WHERE id = 1 OR 1=1',
      [],
      catalog,
      r1,
      'sqlite'
    );
    const propRes = await adapter.executeRead(propGuarded.wrappedSql, propGuarded.params);
    assert.equal(propRes.rows.length, 3);
    assert.ok(propRes.rows.every((row) => Number(row.region_id) === 1));

    // Child tables without direct region_id: units, leases, maintenance_tickets, rent_invoices
    const unitsG = validateAndWrapReadSql('SELECT id, property_id FROM units', [], catalog, r1, 'sqlite');
    const unitsRes = await adapter.executeRead(unitsG.wrappedSql, unitsG.params);
    assert.equal(unitsRes.rows.length, 6);
    assert.ok(unitsRes.rows.every((row) => Number(row.property_id) <= 3));

    const leasesG = validateAndWrapReadSql('SELECT id, unit_id FROM leases', [], catalog, r1, 'sqlite');
    const leasesRes = await adapter.executeRead(leasesG.wrappedSql, leasesG.params);
    assert.equal(leasesRes.rows.length, 5);
    assert.ok(leasesRes.rows.every((row) => Number(row.unit_id) <= 6));

    const invG = validateAndWrapReadSql('SELECT id, lease_id FROM rent_invoices', [], catalog, r1, 'sqlite');
    const invRes = await adapter.executeRead(invG.wrappedSql, invG.params);
    assert.equal(invRes.rows.length, 30);
    assert.ok(invRes.rows.every((row) => Number(row.lease_id) <= 5));
  } finally {
    await adapter.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Column denial blocks explicit references and SELECT * on tenants for analyst', async () => {
  const dir = makeTempDir('col-denial');
  const dbPath = resolve(dir, 'demo.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });
  const adapter = new SqliteAdapter(dbPath);

  try {
    const catalog = await adapter.introspect();
    const analyst = validatePrincipal('analyst');
    const tenantsTable = catalog.tables.find((t) => t.name === 'tenants')!;

    const allowed = getAllowedColumns(tenantsTable, analyst);
    assert.ok(!allowed.includes('contact_email'));
    assert.ok(!allowed.includes('phone'));

    assert.throws(() => assertColumnReadable(tenantsTable, 'contact_email', analyst), PolicyError);
    assert.throws(() => assertColumnReadable(tenantsTable, 'phone', analyst), PolicyError);

    // Custom SQL SELECT * and WHERE contact_email LIKE ... both rejected
    assert.throws(
      () => validateAndWrapReadSql('SELECT * FROM tenants', [], catalog, analyst, 'sqlite'),
      PolicyError
    );
    assert.throws(
      () =>
        validateAndWrapReadSql(
          "SELECT id, company_name FROM tenants WHERE contact_email LIKE 'a%'",
          [],
          catalog,
          analyst,
          'sqlite'
        ),
      PolicyError
    );

    // Explicit allowed columns succeed
    const ok = validateAndWrapReadSql(
      'SELECT id, company_name, sector FROM tenants',
      [],
      catalog,
      analyst,
      'sqlite'
    );
    const res = await adapter.executeRead(ok.wrappedSql, ok.params);
    assert.equal(res.rows.length, 9);
    assert.ok(!('contact_email' in res.rows[0]));
  } finally {
    await adapter.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('SQL guardrails reject injection, multi-statements, comments, DDL/DML, RECURSIVE, UNION, system tables, and clamp limits', async () => {
  const dir = makeTempDir('guardrails');
  const dbPath = resolve(dir, 'demo.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });
  const adapter = new SqliteAdapter(dbPath);

  try {
    const catalog = await adapter.introspect();
    const exec = validatePrincipal('executive');

    const badQueries = [
      'SELECT * FROM properties; DROP TABLE properties',
      'SELECT * FROM properties -- comment bypass',
      'SELECT /* hidden */ * FROM properties',
      'SELECT * FROM properties # mysql comment',
      "SELECT id FROM properties WHERE name = '\\' OR 1=1'",
      "SELECT id FROM properties WHERE name = E'foo\\''",
      'SELECT $$hello$$ FROM properties',
      'SELECT ?1 AS leaked, id FROM properties',
      'SELECT id FROM properties) UNION SELECT id FROM tenants',
      'SELECT t.company_name, t.contact_email FROM properties p, tenants t',
      'SELECT t.contact_email FROM properties p JOIN [tenants] t ON p.id = t.id',
      'SELECT p.id FROM properties JOIN [main].[properties] p ON 1=1',
      'SELECT * FROM properties p JOIN (tenants) ON 1=1',
      "SELECT query_to_xml('SELECT * FROM tenants', true, false, '') FROM properties",
      'DELETE FROM units WHERE id = 1',
      'UPDATE properties SET valuation_eur = 0',
      'INSERT INTO regions (id, code, name, country) VALUES (9, "X", "Y", "Z")',
      'PRAGMA table_info(properties)',
      'ATTACH DATABASE "evil.db" AS evil',
      'WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT * FROM c',
      'SELECT id FROM properties UNION SELECT id FROM tenants',
      'SELECT * FROM sqlite_master',
      'SELECT * FROM sqlite_temp_master',
      'SELECT * FROM main.properties',
      'SELECT randomblob(1000000) FROM properties',
      "SELECT * FROM pragma_table_info('properties')",
      'SELECT * FROM nonexistent_table',
      'SELECT * FROM properties CROSS JOIN units',
    ];

    for (const q of badQueries) {
      assert.throws(
        () => validateAndWrapReadSql(q, [], catalog, exec, 'sqlite'),
        (err: unknown) => err instanceof GuardrailError || err instanceof PolicyError,
        `Expected guardrail rejection for: ${q}`
      );
    }

    // Arithmetic multiplication on joined restricted table must still be allowed for analyst
    const arith = validateAndWrapReadSql(
      'SELECT t.company_name, l.monthly_rent_eur * 12 AS annual_rent FROM leases l JOIN tenants t ON l.tenant_id = t.id',
      [],
      catalog,
      validatePrincipal('analyst'),
      'sqlite'
    );
    const arithRes = await adapter.executeRead(arith.wrappedSql, arith.params);
    assert.equal(arithRes.rows.length, 9);

    assert.equal(clampRowLimit(99999), MAX_ROW_LIMIT);
    assert.equal(clampRowLimit(0), 1);

    // RBAC write/approval assertions
    assert.throws(() => assertCanProposeMutation('properties', exec), PolicyError);
    assert.throws(() => assertCanApproveMutation(exec), PolicyError);
    assert.throws(() => assertCanApproveMutation(validatePrincipal('regional_manager', 1)), PolicyError);
    assert.throws(() => assertCanProposeMutation('properties', validatePrincipal('regional_manager', 1)), PolicyError);
    assert.doesNotThrow(() => assertCanProposeMutation('maintenance_tickets', validatePrincipal('regional_manager', 1)));
    assert.doesNotThrow(() => assertCanProposeMutation('units', validatePrincipal('regional_manager', 1)));
    assert.doesNotThrow(() => assertCanApproveMutation(validatePrincipal('admin')));
  } finally {
    await adapter.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
