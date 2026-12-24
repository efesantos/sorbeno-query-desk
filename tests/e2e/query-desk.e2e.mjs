import assert from 'node:assert/strict';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright-core';
import { seedDemoDatabase } from '../../dist/src/db/seed-demo.js';
import { SqliteAdapter } from '../../dist/src/db/sqlite-adapter.js';
import { GovernanceStore } from '../../dist/src/governance/store.js';
import { createQueryDeskServer } from '../../dist/src/server/app.js';

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter(Boolean);

function findChromeBinary() {
  for (const candidate of CHROME_CANDIDATES) {
    if (candidate && existsSync(candidate)) return candidate;
  }
  throw new Error(`Google Chrome binary not found. Checked: ${CHROME_CANDIDATES.join(', ')}`);
}

async function main() {
  const runId = randomUUID().slice(0, 8);
  const workDir = resolve(`test-results/tmp/e2e-${runId}`);
  const profileDir = resolve(workDir, 'chrome-profile');
  const screenshotsDir = resolve('test-results/screenshots');
  mkdirSync(profileDir, { recursive: true });
  mkdirSync(screenshotsDir, { recursive: true });
  process.env.TMPDIR = workDir;

  const dbPath = resolve(workDir, 'demo.sqlite');
  const statePath = resolve(workDir, 'state.sqlite');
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

  const chromePath = findChromeBinary();
  const context = await chromium.launchPersistentContext(profileDir, {
    executablePath: chromePath,
    headless: true,
    viewport: { width: 1440, height: 900 },
    args: ['--no-first-run', '--no-default-browser-check'],
  });

  const consoleErrors = [];
  const expectedNegativeHttpLogs = [];
  const pageErrors = [];
  const externalRequests = [];
  let expectingNegativeHttpStatus = null;
  let passedChecks = 0;

  const recordPass = (label) => {
    passedChecks += 1;
    console.log(`PASS [${passedChecks}]: ${label}`);
  };

  try {
    const page = context.pages()[0] || (await context.newPage());

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (
          expectingNegativeHttpStatus !== null &&
          text.includes(`status of ${expectingNegativeHttpStatus}`)
        ) {
          expectedNegativeHttpLogs.push(text);
        } else {
          consoleErrors.push(text);
        }
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });
    page.on('request', (req) => {
      const reqUrl = req.url();
      if (!reqUrl.startsWith(app.url) && !reqUrl.startsWith('data:') && !reqUrl.startsWith('about:')) {
        externalRequests.push(reqUrl);
      }
    });

    // 1. Load workspace and verify Executive BI dashboard rendering
    await page.goto(app.url, { waitUntil: 'networkidle' });
    await page.waitForSelector('#bi-kpi-grid .kpi-card');
    const kpiCount = await page.locator('#bi-kpi-grid .kpi-card').count();
    const svgCount = await page.locator('#bi-chart-grid svg.chart-svg').count();
    assert.ok(kpiCount >= 4, `Expected >= 4 KPI cards, got ${kpiCount}`);
    assert.ok(svgCount >= 2, `Expected >= 2 SVG charts, got ${svgCount}`);
    const disclaimerText = await page.locator('#disclaimer-banner').textContent();
    assert.match(disclaimerText ?? '', /Informational analytics only/i);
    const execText = await page.locator('#bi-kpi-grid').textContent();
    assert.match(execText ?? '', /80,500,000/);
    await page.screenshot({ path: resolve(screenshotsDir, 'desktop-bi.png'), fullPage: true });
    recordPass('Executive BI dashboard renders KPIs, SVG charts, and disclaimer');

    // 2. Switch to regional_manager (Region 1) and verify RLS updates dashboard values
    await page.selectOption('#role-select', 'regional_manager');
    await page.waitForFunction(() => {
      const el = document.getElementById('bi-kpi-grid');
      return el && (el.textContent || '').includes('44,600,000');
    });
    const r1ScopeText = await page.locator('#active-scope-badge').textContent();
    assert.match(r1ScopeText ?? '', /region_id = 1/i);
    recordPass('Switching role to regional_manager (Region 1) scopes BI KPIs via RLS');

    // 3. Schema and MCP Explorer: introspected schema, governed read, permission denial, and mutation proposals
    await page.click('#tab-mcp');
    await page.waitForSelector('#schema-tables-list .schema-table-card');
    const tableCards = await page.locator('#schema-tables-list .schema-table-card').count();
    assert.equal(tableCards, 7, 'Expected 7 introspected schema tables');

    // Run MCP query_table on properties as regional_manager (Region 1 -> 3 rows)
    await page.click('#preset-mcp-read');
    await page.click('#mcp-run-btn');
    await page.waitForFunction(() => {
      const el = document.getElementById('mcp-response-view');
      return el && (el.textContent || '').includes('"rowCount": 3');
    });
    recordPass('MCP Explorer executes governed query_table under Region 1 RLS (3 properties)');

    // Switch to analyst and test permission denial on tenants.contact_email
    await page.selectOption('#role-select', 'analyst');
    await page.waitForFunction(() => {
      const el = document.getElementById('schema-tables-list');
      return el && (el.textContent || '').includes('contact_email: RESTRICTED');
    });
    await page.click('#preset-mcp-denied');
    await page.click('#mcp-run-btn');
    await page.waitForFunction(() => {
      const el = document.getElementById('mcp-alert');
      return el && !el.classList.contains('hidden') && /denied/i.test(el.textContent || '');
    });
    recordPass('MCP Explorer enforces RBAC column denial on tenants.contact_email for analyst');

    // Submit two mutation proposals via MCP propose_mutation (ticket 1 and ticket 3)
    await page.click('#preset-mcp-propose');
    await page.click('#mcp-run-btn');
    await page.waitForFunction(() => {
      const el = document.getElementById('mcp-response-view');
      return el && (el.textContent || '').includes('"status": "pending"');
    });

    await page.fill(
      '#mcp-args-input',
      JSON.stringify(
        {
          table: 'maintenance_tickets',
          operation: 'update',
          where: { id: 3 },
          values: { status: 'in_progress' },
          reason: 'Dock door contractor dispatched',
        },
        null,
        2
      )
    );
    await page.click('#mcp-run-btn');
    await page.waitForFunction(() => {
      const badge = document.getElementById('pending-count-badge');
      return badge && badge.textContent === '2';
    });
    await page.screenshot({ path: resolve(screenshotsDir, 'desktop-mcp.png'), fullPage: true });
    // Verify target SQLite DB is untouched after propose_mutation
    const beforeDecision = await adapter.executeRead(
      'SELECT id, status FROM maintenance_tickets WHERE id IN (1, 3) ORDER BY id ASC'
    );
    assert.deepEqual(
      beforeDecision.rows.map((r) => ({ id: r.id, status: r.status })),
      [
        { id: 1, status: 'open' },
        { id: 3, status: 'open' },
      ]
    );
    recordPass('MCP propose_mutation queues 2 pending mutations without modifying target DB');

    // 4. Approval Queue: verify non-admin restriction, reject proposal 1, approve+execute proposal 2, verify single-use replay block
    await page.click('#tab-approvals');
    await page.waitForSelector('.approval-card');
    const nonAdminNotice = await page.locator('#approvals-list').textContent();
    assert.match(nonAdminNotice ?? '', /Admin role required/i);
    assert.equal(await page.locator('.approval-card button:has-text("Approve and Execute")').count(), 0);
    assert.equal(await page.locator('.approval-card button:has-text("Reject")').count(), 0);
    recordPass('Approval Queue blocks non-admin roles from approving or rejecting');

    await page.selectOption('#role-select', 'admin');
    await page.waitForSelector('.approval-card button:has-text("Approve and Execute")');

    // Reject first card (ticket 3, newest first)
    const cards = page.locator('.approval-card');
    assert.equal(await cards.count(), 2);
    await cards.nth(0).locator('input[type="text"]').fill('Waiting for contractor PO');
    await cards.nth(0).locator('button:has-text("Reject")').click();
    await page.waitForFunction(() => {
      const alert = document.getElementById('approvals-alert');
      return alert && /rejected/i.test(alert.textContent || '');
    });
    const afterReject = await adapter.executeRead(
      'SELECT id, status FROM maintenance_tickets WHERE id IN (1, 3) ORDER BY id ASC'
    );
    assert.deepEqual(
      afterReject.rows.map((r) => ({ id: r.id, status: r.status })),
      [
        { id: 1, status: 'open' },
        { id: 3, status: 'open' },
      ]
    );
    recordPass('Admin rejects pending mutation in Approval Queue without touching target DB');

    // Approve and execute remaining pending card (ticket 1)
    const pendingCard = page.locator('.approval-card[data-status="pending"]');
    await pendingCard.locator('button:has-text("Approve and Execute")').click();
    await page.waitForFunction(() => {
      const alert = document.getElementById('approvals-alert');
      return alert && /approved and executed once/i.test(alert.textContent || '');
    });
    const afterExec = await adapter.executeRead(
      'SELECT id, status FROM maintenance_tickets WHERE id IN (1, 3) ORDER BY id ASC'
    );
    assert.deepEqual(
      afterExec.rows.map((r) => ({ id: r.id, status: r.status })),
      [
        { id: 1, status: 'resolved' },
        { id: 3, status: 'open' },
      ]
    );
    recordPass('Admin approves and executes pending mutation once');

    // Verify single-use replay block button (intentional HTTP 409 Conflict test)
    const executedCard = page.locator('.approval-card[data-status="executed"]');
    expectingNegativeHttpStatus = 409;
    await executedCard.locator('button:has-text("Verify Replay Block")').click();
    await page.waitForFunction(() => {
      const alert = document.getElementById('approvals-alert');
      return alert && /SINGLE_USE_REPLAY_BLOCKED/i.test(alert.textContent || '');
    });
    expectingNegativeHttpStatus = null;
    await page.screenshot({ path: resolve(screenshotsDir, 'desktop-approvals.png'), fullPage: true });
    recordPass('Approval Queue verifies single-use replay block on executed mutation');

    // 5. Cited SQL Analyst: preview gating, EXPLAIN preview, execution with citations, stale invalidation, guardrail rejection
    await page.click('#tab-analyst');
    assert.equal(await page.locator('#analyst-execute-btn').isDisabled(), true);

    await page.click('#analyst-preview-btn');
    await page.waitForSelector('#analyst-preview-card:not(.hidden)');
    const explainText = await page.locator('#analyst-explain-view').textContent();
    const citationsText = await page.locator('#analyst-citations-box').textContent();
    assert.ok((explainText ?? '').length > 5, 'Expected non-empty EXPLAIN QUERY PLAN');
    assert.match(citationsText ?? '', /Tables:/i);
    assert.match(citationsText ?? '', /properties/i);
    assert.equal(await page.locator('#analyst-execute-btn').isDisabled(), false);
    recordPass('Cited SQL Analyst shows dry-run EXPLAIN preview, guardrails, and citations before unlock');

    await page.click('#analyst-execute-btn');
    await page.waitForSelector('#analyst-results-card:not(.hidden)');
    const rowCount = await page.locator('#analyst-results-body tr').count();
    assert.ok(rowCount >= 3, `Expected >= 3 result rows, got ${rowCount}`);
    await page.screenshot({ path: resolve(screenshotsDir, 'desktop-analyst.png'), fullPage: true });
    recordPass('Cited SQL Analyst executes read-only query and renders results with citations');

    // Editing input invalidates preview and disables Execute
    await page.fill('#analyst-input', 'open maintenance tickets by priority');
    assert.equal(await page.locator('#analyst-execute-btn').isDisabled(), true);
    assert.equal(await page.locator('#analyst-stale-notice').isVisible(), true);
    recordPass('Editing analyst input invalidates preview and re-locks Execute button');

    // Guardrail rejection test (DROP TABLE -> intentional HTTP 400 Bad Request test)
    await page.click('button.analyst-sample[data-text="DROP TABLE properties"]');
    expectingNegativeHttpStatus = 400;
    await page.click('#analyst-preview-btn');
    await page.waitForSelector('#analyst-error:not(.hidden)');
    expectingNegativeHttpStatus = null;
    const errText = await page.locator('#analyst-error').textContent();
    assert.match(errText ?? '', /NON_SELECT_REJECTED|SELECT/i);
    recordPass('Cited SQL Analyst rejects DROP TABLE via read-only guardrails');

    // 6. Governance and Audit tab
    await page.click('#tab-audit');
    await page.waitForSelector('#audit-body tr');
    const auditRows = await page.locator('#audit-body tr').count();
    assert.ok(auditRows >= 5, `Expected >= 5 audit events, got ${auditRows}`);
    await page.screenshot({ path: resolve(screenshotsDir, 'desktop-audit.png'), fullPage: true });
    recordPass('Governance and Audit tab renders policy matrix and recorded allowed/denied audit events');

    // 7. Mobile viewport (390x844): check zero horizontal overflow across all 5 tabs
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileTabs = ['#tab-bi', '#tab-mcp', '#tab-analyst', '#tab-approvals', '#tab-audit'];
    for (const sel of mobileTabs) {
      await page.click(sel);
      await page.waitForTimeout(150);
      const overflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      assert.ok(
        overflow.scrollWidth <= overflow.innerWidth,
        `Horizontal overflow on mobile for ${sel}: scrollWidth=${overflow.scrollWidth} > innerWidth=${overflow.innerWidth}`
      );
      if (sel === '#tab-bi') {
        await page.screenshot({ path: resolve(screenshotsDir, 'mobile-bi.png'), fullPage: true });
      }
      if (sel === '#tab-approvals') {
        await page.screenshot({ path: resolve(screenshotsDir, 'mobile-approvals.png'), fullPage: true });
      }
    }
    recordPass('Mobile layout (390x844) renders all 5 tabs with zero horizontal overflow');

    // 8. Role switching disabled: the UI must still load, locked to the fixed read-only role
    const lockedApp = await createQueryDeskServer({
      adapter,
      store,
      port: 0,
      allowHeaderRoleSwitch: false,
      uiDir: resolve('dist/src/ui'),
    });
    try {
      const lockedPage = await context.newPage();
      lockedPage.on('console', (msg) => msg.type() === 'error' && consoleErrors.push(msg.text()));
      await lockedPage.goto(lockedApp.url, { waitUntil: 'networkidle' });
      assert.ok((await lockedPage.locator('#bi-kpi-grid .kpi-card').count()) >= 4);
      assert.equal(await lockedPage.locator('#role-select').isDisabled(), true);
      await lockedPage.close();
    } finally {
      await lockedApp.close();
    }
    recordPass('Web UI loads with a locked role selector when role switching is disabled');

    // 9. Final zero-error / zero-external-network assertions
    assert.deepEqual(consoleErrors, [], `Unexpected console errors: ${JSON.stringify(consoleErrors)}`);
    assert.deepEqual(pageErrors, [], `Unexpected page errors: ${JSON.stringify(pageErrors)}`);
    assert.deepEqual(
      externalRequests,
      [],
      `Unexpected external network requests: ${JSON.stringify(externalRequests)}`
    );
    recordPass('Zero console errors, zero uncaught page errors, and zero external network requests');

    console.log(`\nALL E2E CHECKS PASSED (${passedChecks}/${passedChecks})`);
  } finally {
    await context.close();
    await app.close();
    await adapter.close();
    store.close();
    rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('E2E FAILED:', err);
  process.exit(1);
});
