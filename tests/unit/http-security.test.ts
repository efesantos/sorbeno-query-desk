import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import http from 'node:http';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { GovernanceStore } from '../../src/governance/store.js';
import { createQueryDeskServer } from '../../src/server/app.js';
import { SecurityError, STRICT_CSP, assertLoopbackHost } from '../../src/server/security.js';
import { validatePrincipal } from '../../src/governance/policy.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

function rawRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolveReq, rejectReq) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: options.port,
        path: options.path,
        method: options.method,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolveReq({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', rejectReq);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

test('assertLoopbackHost blocks 0.0.0.0 by default and allows only with explicit container opt-in', () => {
  assert.equal(assertLoopbackHost('127.0.0.1', {}), '127.0.0.1');
  assert.equal(assertLoopbackHost('localhost', {}), 'localhost');
  assert.throws(() => assertLoopbackHost('0.0.0.0', {}), SecurityError);
  assert.throws(() => assertLoopbackHost('192.168.1.5', {}), SecurityError);
  assert.equal(assertLoopbackHost('0.0.0.0', { QUERY_DESK_ALLOW_CONTAINER_BIND: 'true' }), '0.0.0.0');
  assert.throws(
    () => assertLoopbackHost('192.168.1.5', { QUERY_DESK_ALLOW_CONTAINER_BIND: 'true' }),
    SecurityError
  );
});

test('HTTP server enforces Host, Origin, Origin null, Sec-Fetch-Site, Content-Type, CSP, noindex, and fail-closed roles', async () => {
  const dir = makeTempDir('http-sec');
  const dbPath = resolve(dir, 'demo.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);
  const app = await createQueryDeskServer({
    adapter,
    store,
    host: '127.0.0.1',
    port: 0,
    uiDir: resolve('dist/src/ui'),
  });

  try {
    // HTML page includes strict CSP, X-Robots-Tag, X-Frame-Options, and meta noindex
    const home = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/',
      headers: { Host: `127.0.0.1:${app.port}` },
    });
    assert.equal(home.status, 200);
    assert.equal(home.headers['content-security-policy'], STRICT_CSP);
    assert.equal(home.headers['x-robots-tag'], 'noindex, nofollow');
    assert.equal(home.headers['x-frame-options'], 'DENY');
    assert.equal(home.headers['x-content-type-options'], 'nosniff');
    assert.ok(home.body.includes('<meta name="robots" content="noindex, nofollow">'));

    // Spoofed Host header rejected with 403
    const badHost = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/health',
      headers: { Host: 'evil.example' },
    });
    assert.equal(badHost.status, 403);

    // Cross-origin POST rejected with 403
    const badOrigin = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    assert.equal(badOrigin.status, 403);

    // Origin: null rejected with 403
    const nullOrigin = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        Origin: 'null',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    assert.equal(nullOrigin.status, 403);

    // Sec-Fetch-Site: cross-site rejected with 403
    const crossSite = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/api/analyst/preview',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Sec-Fetch-Site': 'cross-site',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ mode: 'natural_language', question: 'list properties' }),
    });
    assert.equal(crossSite.status, 403);

    // Non-JSON Content-Type rejected with 415
    const textPost = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'text/plain',
      },
      body: 'not json',
    });
    assert.equal(textPost.status, 415);

    // Invalid role header fails closed with 400
    const badRole = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/api/workspace',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'X-Query-Desk-Role': 'root',
      },
    });
    assert.equal(badRole.status, 400);

    // Omitted role defaults to executive and never leaks filesystem paths or secrets
    const wsRes = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/api/workspace',
      headers: { Host: `127.0.0.1:${app.port}` },
    });
    assert.equal(wsRes.status, 200);
    const ws = JSON.parse(wsRes.body) as { principal: { role: string }; databaseLabel: string };
    assert.equal(ws.principal.role, 'executive');
    assert.ok(!wsRes.body.includes(dir));

    // Executive GET /api/audit returns 403
    const execAudit = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/api/audit',
      headers: { Host: `127.0.0.1:${app.port}`, 'X-Query-Desk-Role': 'executive' },
    });
    assert.equal(execAudit.status, 403);

    // regional_manager without X-Query-Desk-Region returns 400
    const missingRegion = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/api/dashboard',
      headers: { Host: `127.0.0.1:${app.port}`, 'X-Query-Desk-Role': 'regional_manager' },
    });
    assert.equal(missingRegion.status, 400);

    // Malformed JSON on POST /mcp returns JSON-RPC -32700 envelope
    const badMcpJson = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/mcp',
      headers: { Host: `127.0.0.1:${app.port}`, 'Content-Type': 'application/json' },
      body: '{invalid json',
    });
    assert.equal(badMcpJson.status, 200);
    assert.equal((JSON.parse(badMcpJson.body) as { error: { code: number } }).error.code, -32700);

    // HTTP Approval workflow: propose as analyst -> non-admin approve 403 -> admin approve+execute 200 -> replay 409
    const proposeRes = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/api/approvals/propose',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'application/json',
        'X-Query-Desk-Role': 'analyst',
      },
      body: JSON.stringify({
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 1 },
        values: { status: 'resolved' },
        reason: 'HTTP security approval test',
      }),
    });
    assert.equal(proposeRes.status, 201);
    const proposed = JSON.parse(proposeRes.body) as { id: string };

    const nonAdminApprove = await rawRequest({
      port: app.port,
      method: 'POST',
      path: `/api/approvals/${proposed.id}/approve`,
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'application/json',
        'X-Query-Desk-Role': 'analyst',
      },
      body: JSON.stringify({ reason: 'Unauthorized attempt' }),
    });
    assert.equal(nonAdminApprove.status, 403);

    const adminApprove = await rawRequest({
      port: app.port,
      method: 'POST',
      path: `/api/approvals/${proposed.id}/approve`,
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'application/json',
        'X-Query-Desk-Role': 'admin',
      },
      body: JSON.stringify({ reason: 'Approved over HTTP' }),
    });
    assert.equal(adminApprove.status, 200);

    const adminExec = await rawRequest({
      port: app.port,
      method: 'POST',
      path: `/api/approvals/${proposed.id}/execute`,
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'application/json',
        'X-Query-Desk-Role': 'admin',
      },
      body: JSON.stringify({}),
    });
    assert.equal(adminExec.status, 200);

    const replayExec = await rawRequest({
      port: app.port,
      method: 'POST',
      path: `/api/approvals/${proposed.id}/execute`,
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'application/json',
        'X-Query-Desk-Role': 'admin',
      },
      body: JSON.stringify({}),
    });
    assert.equal(replayExec.status, 409);
  } finally {
    await app.close();
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Pinned MCP principal ignores caller role headers when header role switching is disabled', async () => {
  const dir = makeTempDir('http-pinned');
  const dbPath = resolve(dir, 'demo.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);
  const app = await createQueryDeskServer({
    adapter,
    store,
    host: '127.0.0.1',
    port: 0,
    allowHeaderRoleSwitch: false,
    pinnedMcpPrincipal: validatePrincipal('regional_manager', 1),
    uiDir: resolve('dist/src/ui'),
  });

  try {
    // Caller attempts to spoof X-Query-Desk-Role: admin on POST /mcp, still constrained to regional_manager region 1
    const res = await rawRequest({
      port: app.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'Content-Type': 'application/json',
        'X-Query-Desk-Role': 'admin',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'query_table', arguments: { table: 'properties' } },
      }),
    });
    assert.equal(res.status, 200);
    const body = JSON.parse(res.body) as { result: { structuredContent: { rows: Array<{ region_id: number }> } } };
    assert.equal(body.result.structuredContent.rows.length, 3);
    assert.ok(body.result.structuredContent.rows.every((r) => r.region_id === 1));

    // Non-MCP API route with X-Query-Desk-Role header is rejected with 403 ROLE_SWITCH_DISABLED
    const switchAttempt = await rawRequest({
      port: app.port,
      method: 'GET',
      path: '/api/dashboard',
      headers: {
        Host: `127.0.0.1:${app.port}`,
        'X-Query-Desk-Role': 'admin',
      },
    });
    assert.equal(switchAttempt.status, 403);
  } finally {
    await app.close();
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
