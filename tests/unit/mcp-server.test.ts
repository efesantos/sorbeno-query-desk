import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { validatePrincipal } from '../../src/governance/policy.js';
import { GovernanceStore } from '../../src/governance/store.js';
import { McpHandler } from '../../src/mcp/server.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

test('McpHandler serves initialize, tools/list (no approval execution tools), resources, governed reads, denials, and proposals', async () => {
  const dir = makeTempDir('mcp');
  const dbPath = resolve(dir, 'demo.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);

  try {
    const catalog = await adapter.introspect();
    const mcp = new McpHandler(adapter, store, catalog);
    const analyst = validatePrincipal('analyst');
    const r1 = validatePrincipal('regional_manager', 1);

    const init = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' }, analyst);
    assert.equal((init?.result as { serverInfo: { name: string } }).serverInfo.name, 'Sorbeno Query Desk');

    const toolsRes = await mcp.handleRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, analyst);
    const toolNames = ((toolsRes?.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name);
    assert.deepEqual(toolNames, [
      'schema_overview',
      'query_table',
      'aggregate_table',
      'propose_mutation',
      'list_approvals',
    ]);
    assert.ok(!toolNames.includes('review_approval'));
    assert.ok(!toolNames.includes('execute_approval'));

    // Resource read filters denied columns for analyst
    const resRead = await mcp.handleRequest(
      { jsonrpc: '2.0', id: 3, method: 'resources/read', params: { uri: 'query-desk://schema/table/tenants' } },
      analyst
    );
    const text = (resRead?.result as { contents: Array<{ text: string }> }).contents[0].text;
    const parsed = JSON.parse(text) as { tables: Array<{ columns: Array<{ name: string }>; restrictedColumns: string[] }> };
    assert.ok(!parsed.tables[0].columns.some((c) => c.name === 'contact_email'));
    assert.deepEqual(parsed.tables[0].restrictedColumns.sort(), ['contact_email', 'phone']);

    // query_table enforces RLS for regional_manager
    const queryRes = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'query_table', arguments: { table: 'properties', limit: 20 } },
      },
      r1
    );
    const qBody = (queryRes?.result as { isError: boolean; structuredContent: { rows: Array<{ region_id: number }> } });
    assert.equal(qBody.isError, false);
    assert.equal(qBody.structuredContent.rows.length, 3);
    assert.ok(qBody.structuredContent.rows.every((row) => row.region_id === 1));

    // query_table blocks denied column and SQL injection table names
    const deniedRes = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'query_table', arguments: { table: 'tenants', columns: ['id', 'contact_email'] } },
      },
      analyst
    );
    assert.equal((deniedRes?.result as { isError: boolean }).isError, true);

    const sqliRes = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'query_table', arguments: { table: 'properties; DROP TABLE properties' } },
      },
      analyst
    );
    assert.equal((sqliRes?.result as { isError: boolean }).isError, true);

    // aggregate_table enforces RLS
    const aggRes = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: {
          name: 'aggregate_table',
          arguments: {
            table: 'maintenance_tickets',
            groupBy: ['status'],
            metrics: [{ fn: 'count' }, { fn: 'sum', column: 'estimated_cost_eur' }],
          },
        },
      },
      r1
    );
    const aggBody = aggRes?.result as { isError: boolean; structuredContent: { rows: Array<{ row_count: number }> } };
    assert.equal(aggBody.isError, false);
    const totalR1Tickets = aggBody.structuredContent.rows.reduce((sum, r) => sum + Number(r.row_count), 0);
    assert.equal(totalR1Tickets, 6);

    // propose_mutation queues without modifying DB
    const propRes = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: {
          name: 'propose_mutation',
          arguments: {
            table: 'maintenance_tickets',
            operation: 'update',
            where: { id: 1 },
            values: { status: 'resolved' },
            reason: 'Queued via MCP',
          },
        },
      },
      analyst
    );
    const propBody = propRes?.result as { isError: boolean; structuredContent: { status: string } };
    assert.equal(propBody.isError, false);
    assert.equal(propBody.structuredContent.status, 'pending');
    // Direct tool call for approval execution is rejected (human-only boundary)
    const selfApprove = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: { name: 'execute_approval', arguments: { id: 'fake' } },
      },
      validatePrincipal('admin')
    );
    assert.equal((selfApprove?.result as { isError: boolean }).isError, true);

    // JSON-RPC 2.0 notification omitting id returns null (no unsolicited error)
    const notif = await mcp.handleRequest(
      { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } },
      analyst
    );
    assert.equal(notif, null);

    // Denied propose_mutation column attempt is audit-logged
    const badProp = await mcp.handleRequest(
      {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'propose_mutation',
          arguments: {
            table: 'maintenance_tickets',
            operation: 'update',
            where: { 'id; DROP TABLE properties': 1 },
            values: { status: 'resolved' },
            reason: 'Injection probe',
          },
        },
      },
      analyst
    );
    assert.equal((badProp?.result as { isError: boolean }).isError, true);
    const audit = store.listAuditEvents(validatePrincipal('admin'));
    assert.ok(audit.some((e) => e.action === 'propose_mutation' && e.outcome === 'denied'));
  } finally {
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('MCP stdio transport handles immediate stdin EOF piping cleanly and never mutates an existing custom SQLite DB', async () => {
  const dir = makeTempDir('mcp-stdio');
  const customDbPath = resolve(dir, 'custom.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  const raw = new DatabaseSync(customDbPath);
  raw.exec("CREATE TABLE widgets (id INTEGER PRIMARY KEY, label TEXT NOT NULL); INSERT INTO widgets VALUES (1, 'alpha');");
  raw.close();

  try {
    const child = spawn(
      process.execPath,
      ['--no-warnings', resolve('dist/src/mcp/stdio.js'), '--role', 'executive', '--db', customDbPath, '--state-db', statePath],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );

    let stdout = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });

    const closed = new Promise<number | null>((resolveClose, rejectClose) => {
      child.on('error', rejectClose);
      child.on('close', (code) => resolveClose(code));
    });

    // Write multiple JSON-RPC requests plus invalid JSON and immediately close stdin (EOF piping)
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    child.stdin.write('not-valid-json\n');
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'query_table', arguments: { table: 'widgets' } },
      })}\n`
    );
    child.stdin.end();

    const code = await closed;
    assert.equal(code, 0);
    const lines = stdout.trim().split('\n').filter(Boolean);
    assert.equal(lines.length, 3);
    const res1 = JSON.parse(lines[0]) as { id: number; result: { serverInfo: { name: string } } };
    const resErr = JSON.parse(lines[1]) as { error: { code: number } };
    const res2 = JSON.parse(lines[2]) as { id: number; result: { structuredContent: { rows: Array<{ label: string }> } } };
    assert.equal(res1.result.serverInfo.name, 'Sorbeno Query Desk');
    assert.equal(resErr.error.code, -32700);
    assert.equal(res2.result.structuredContent.rows[0].label, 'alpha');

    // Verify custom SQLite DB was NOT mutated by demo seeding
    const verify = new DatabaseSync(customDbPath, { readOnly: true });
    const tables = verify
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
      .all() as Array<{ name: string }>;
    verify.close();
    assert.deepEqual(tables.map((t) => t.name), ['widgets']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
