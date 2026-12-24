import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { PolicyError, validatePrincipal } from '../../src/governance/policy.js';
import { GuardrailError } from '../../src/governance/guardrails.js';
import { GovernanceStore } from '../../src/governance/store.js';
import { SqlAnalyst } from '../../src/analyst/nl-sql.js';
import { ByokError, loadByokConfigFromEnv } from '../../src/analyst/byok.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

test('SqlAnalyst translates local NL questions with dry-run EXPLAIN, citations, disambiguation, RLS, and fail-closed refusal', async () => {
  const dir = makeTempDir('analyst');
  const dbPath = resolve(dir, 'demo.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);
  const analyst = new SqlAnalyst(adapter, store, loadByokConfigFromEnv({}));

  try {
    const catalog = await adapter.introspect();
    const exec = validatePrincipal('executive');
    const r1 = validatePrincipal('regional_manager', 1);
    const analystRole = validatePrincipal('analyst');

    assert.equal(analyst.getByokStatus().enabled, false);

    // 1. Multi-table join + column disambiguation
    const preview1 = await analyst.previewQuestion('total monthly rent by asset class', catalog, exec);
    assert.equal(preview1.engine, 'local_deterministic');
    assert.equal(preview1.guardrails.readOnly, true);
    assert.ok(preview1.explainPlan.length > 0);
    assert.ok(preview1.citations.tables.includes('properties'));
    assert.ok(preview1.citations.relationships.length >= 1);
    assert.ok(preview1.citations.notes.some((n) => n.includes('Disambiguated')));

    const exec1 = await analyst.executeQuery(
      { mode: 'natural_language', question: 'total monthly rent by asset class' },
      catalog,
      exec
    );
    assert.ok(exec1.rows.length >= 3);

    // 2. Filter + group by
    const exec2 = await analyst.executeQuery(
      { mode: 'natural_language', question: 'open maintenance tickets by priority' },
      catalog,
      exec
    );
    assert.ok(exec2.rows.length >= 2);
    assert.ok(exec2.sql.includes('?'));

    // 3. Monthly trend
    const exec3 = await analyst.executeQuery(
      { mode: 'natural_language', question: 'monthly rent invoice revenue trend' },
      catalog,
      exec
    );
    assert.equal(exec3.rows.length, 6);

    // 4. Top-N ranking and listing queries
    const topProps = await analyst.executeQuery(
      { mode: 'natural_language', question: 'top properties by valuation' },
      catalog,
      exec
    );
    assert.equal(topProps.rows.length, 5);
    assert.ok('name' in topProps.rows[0]);
    assert.equal(topProps.rows[0].name, 'Tejo Commerce Tower');

    const topCross = await analyst.executeQuery(
      { mode: 'natural_language', question: 'top 3 properties with highest monthly rent' },
      catalog,
      exec
    );
    assert.equal(topCross.rows.length, 3);
    assert.ok(topCross.citations.tables.includes('units'));

    const overdueInv = await analyst.executeQuery(
      { mode: 'natural_language', question: 'overdue rent invoices' },
      catalog,
      exec
    );
    assert.equal(overdueInv.rows.length, 2);
    assert.ok(overdueInv.citations.tables.includes('rent_invoices'));

    // 5. RLS enforced on NL query
    const r1Props = await analyst.executeQuery(
      { mode: 'natural_language', question: 'list properties' },
      catalog,
      r1
    );
    assert.equal(r1Props.rows.length, 3);
    assert.ok(r1Props.citations.policyFilters.some((f) => f.includes('region_id = 1')));

    // 6. Unrecognized prompt fails closed with schema hints
    await assert.rejects(
      () => analyst.previewQuestion('weather forecast on mars', catalog, exec),
      /Available tables:/i
    );

    // 7. Custom SQL guardrails & column denial
    await assert.rejects(
      () => analyst.previewCustomSql('DROP TABLE properties', catalog, exec),
      GuardrailError
    );
    await assert.rejects(
      () => analyst.previewCustomSql('SELECT * FROM tenants', catalog, analystRole),
      PolicyError
    );
  } finally {
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('SqlAnalyst translates NL queries on a non-demo custom 2-table schema', async () => {
  const dir = makeTempDir('analyst-custom');
  const dbPath = resolve(dir, 'custom.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  const raw = new DatabaseSync(dbPath);
  raw.exec(`
    CREATE TABLE teams (id INTEGER PRIMARY KEY, team_name TEXT NOT NULL);
    CREATE TABLE budgets (id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id), quarter TEXT NOT NULL, spend_eur REAL NOT NULL);
    INSERT INTO teams VALUES (1, 'Platform'), (2, 'Data');
    INSERT INTO budgets VALUES (1, 1, 'Q1', 5000), (2, 1, 'Q2', 7000), (3, 2, 'Q1', 4000);
  `);
  raw.close();

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);
  const analyst = new SqlAnalyst(adapter, store, loadByokConfigFromEnv({}));

  try {
    const catalog = await adapter.introspect();
    const res = await analyst.executeQuery(
      { mode: 'natural_language', question: 'total spend by team' },
      catalog,
      validatePrincipal('executive')
    );
    assert.equal(res.rows.length, 2);
    assert.ok(res.citations.tables.includes('budgets'));
    assert.ok(res.citations.tables.includes('teams'));
  } finally {
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('BYOK is strictly off by default and when enabled against a local stub still enforces guardrails and secret redaction', async () => {
  const dir = makeTempDir('byok');
  const dbPath = resolve(dir, 'demo.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);

  // 1. Default config refuses BYOK with zero network calls
  const defaultAnalyst = new SqlAnalyst(adapter, store, loadByokConfigFromEnv({}));
  const catalog = await adapter.introspect();
  await assert.rejects(
    () =>
      defaultAnalyst.previewQuestion('list properties', catalog, validatePrincipal('analyst'), {
        useByok: true,
      }),
    ByokError
  );

  // 2. Local loopback stub verifies payload contains only role-filtered schema (no rows, no denied cols) and SQL passes guardrails
  let receivedBody: Record<string, unknown> | null = null;
  let stubSql = 'SELECT id, name FROM properties';
  const stubServer = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const ch of req) chunks.push(Buffer.from(ch));
    receivedBody = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ sql: stubSql }));
  });

  await new Promise<void>((r) => stubServer.listen(0, '127.0.0.1', () => r()));
  const stubPort = (stubServer.address() as AddressInfo).port;

  try {
    const secretKey = 'sk-local-test-secret-9999';
    const byokAnalyst = new SqlAnalyst(adapter, store, {
      enabled: true,
      endpoint: `http://127.0.0.1:${stubPort}/translate`,
      apiKey: secretKey,
      timeoutMs: 3000,
      maxResponseBytes: 32768,
    });

    const analystPrincipal = validatePrincipal('analyst');
    const preview = await byokAnalyst.previewQuestion('show properties', catalog, analystPrincipal, {
      useByok: true,
    });
    assert.equal(preview.engine, 'byok');
    assert.ok(receivedBody !== null);
    const schemaSent = (receivedBody as { schema: Array<{ table: string; columns: string[] }> }).schema;
    const tenantsSent = schemaSent.find((s) => s.table === 'tenants')!;
    assert.ok(!tenantsSent.columns.includes('contact_email'));
    assert.ok(!JSON.stringify(receivedBody).includes('ops.atlantis@example.com'));

    // Malicious BYOK stub returning DELETE is still blocked by read-only guardrails
    stubSql = 'DELETE FROM properties WHERE id = 1';
    await assert.rejects(
      () => byokAnalyst.previewQuestion('delete properties', catalog, analystPrincipal, { useByok: true }),
      GuardrailError
    );

    // Audit log never leaks secret API key
    const audit = store.listAuditEvents(validatePrincipal('admin'));
    assert.ok(!JSON.stringify(audit).includes(secretKey));
  } finally {
    await new Promise<void>((r) => stubServer.close(() => r()));
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
