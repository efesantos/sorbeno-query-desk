import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { seedDemoDatabase } from '../../src/db/seed-demo.js';
import { SqliteAdapter } from '../../src/db/sqlite-adapter.js';
import { PolicyError, validatePrincipal } from '../../src/governance/policy.js';
import { GovernanceStore } from '../../src/governance/store.js';

function makeTempDir(prefix: string): string {
  const dir = resolve(`test-results/tmp/${prefix}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

test('Full mutation proposal, rejection, single-use execution, replay block, tamper detection, and row-drift rollback', async () => {
  const dir = makeTempDir('approvals');
  const dbPath = resolve(dir, 'demo.sqlite');
  const statePath = resolve(dir, 'state.sqlite');
  seedDemoDatabase(dbPath, { overwrite: true });

  const adapter = new SqliteAdapter(dbPath);
  const store = new GovernanceStore(statePath);

  try {
    const catalog = await adapter.introspect();
    const analyst = validatePrincipal('analyst');
    const r1 = validatePrincipal('regional_manager', 1);
    const r2 = validatePrincipal('regional_manager', 2);
    const exec = validatePrincipal('executive');
    const admin = validatePrincipal('admin');

    // Empty WHERE rejected
    await assert.rejects(
      () =>
        store.proposeMutation(
          { table: 'maintenance_tickets', operation: 'update', values: { status: 'resolved' }, where: {}, reason: 'Broad update' },
          admin,
          catalog,
          adapter
        ),
      PolicyError
    );

    // Cross-region write blocked for regional_manager (ticket 7 belongs to property 4 in region 2)
    await assert.rejects(
      () =>
        store.proposeMutation(
          { table: 'maintenance_tickets', operation: 'update', values: { status: 'resolved' }, where: { id: 7 }, reason: 'Cross-region attempt' },
          r1,
          catalog,
          adapter
        ),
      PolicyError
    );

    // Cross-region FK INSERT blocked for regional_manager
    await assert.rejects(
      () =>
        store.proposeMutation(
          {
            table: 'maintenance_tickets',
            operation: 'insert',
            values: {
              property_id: 4,
              category: 'hvac',
              priority: 'low',
              status: 'open',
              estimated_cost_eur: 500,
              created_on: '2026-12-20',
            },
            reason: 'Cross-region insert',
          },
          r1,
          catalog,
          adapter
        ),
      PolicyError
    );

    // Proposal 1: Valid region-1 ticket update queued without mutating DB
    const prop1 = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 1 },
        values: { status: 'resolved' },
        reason: 'Repair finished on Tejo tower',
      },
      r1,
      catalog,
      adapter
    );
    assert.equal(prop1.status, 'pending');
    assert.equal(prop1.expectedAffectedRows, 1);

    // Verify DB still untouched before approval
    const before = await adapter.executeRead('SELECT status FROM maintenance_tickets WHERE id = ?', [1]);
    assert.equal(before.rows[0].status, 'open');

    // Non-admin cannot approve or reject
    assert.throws(() => store.approveMutation(prop1.id, r1), PolicyError);
    assert.throws(() => store.rejectMutation(prop1.id, analyst, 'nope'), PolicyError);

    // Role-scoped approval visibility
    assert.equal(store.listApprovals(r1).items.length, 1);
    assert.equal(store.listApprovals(r2).items.length, 0);
    assert.equal(store.listApprovals(exec).summary?.redacted, true);
    assert.equal(store.listApprovals(exec).items.length, 0);
    assert.throws(() => store.listAuditEvents(exec), PolicyError);

    // Reject proposal 1 -> terminal rejected, DB untouched
    const rejected = store.rejectMutation(prop1.id, admin, 'Need invoice attachment first');
    assert.equal(rejected.status, 'rejected');
    await assert.rejects(() => store.executeApprovedMutation(prop1.id, admin, adapter), PolicyError);
    const afterReject = await adapter.executeRead('SELECT status FROM maintenance_tickets WHERE id = ?', [1]);
    assert.equal(afterReject.rows[0].status, 'open');

    // Proposal 2: Approve and execute once -> single-use enforced
    const prop2 = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 1 },
        values: { status: 'resolved' },
        reason: 'Invoice verified and approved',
      },
      analyst,
      catalog,
      adapter
    );
    store.approveMutation(prop2.id, admin, 'Approved');

    // Concurrent double-execution attempt: exactly 1 succeeds, 1 fails closed
    const [resA, resB] = await Promise.allSettled([
      store.executeApprovedMutation(prop2.id, admin, adapter),
      store.executeApprovedMutation(prop2.id, admin, adapter),
    ]);
    const fulfilled = [resA, resB].filter((r) => r.status === 'fulfilled');
    const failed = [resA, resB].filter((r) => r.status === 'rejected');
    assert.equal(fulfilled.length, 1);
    assert.equal(failed.length, 1);

    // Verify DB mutated exactly as approved
    const afterExec = await adapter.executeRead('SELECT status FROM maintenance_tickets WHERE id = ?', [1]);
    assert.equal(afterExec.rows[0].status, 'resolved');

    // Replay attempt fails closed
    await assert.rejects(
      () => store.executeApprovedMutation(prop2.id, admin, adapter),
      /Single-use violation/i
    );

    // Proposal 3: Tamper with stored params -> SHA-256 hash mismatch blocks execution
    const prop3 = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 3 },
        values: { status: 'in_progress' },
        reason: 'Start dock door work',
      },
      analyst,
      catalog,
      adapter
    );
    store.approveMutation(prop3.id, admin, 'Approved');
    store.rawExecForVerificationOnly(
      'UPDATE approval_requests SET params_json = ? WHERE id = ?',
      [JSON.stringify(['resolved', 3]), prop3.id]
    );
    await assert.rejects(
      () => store.executeApprovedMutation(prop3.id, admin, adapter),
      /Cryptographic binding mismatch/i
    );
    const ticket3 = await adapter.executeRead('SELECT status FROM maintenance_tickets WHERE id = ?', [3]);
    assert.equal(ticket3.rows[0].status, 'open');

    // Proposal 4: Row-count drift between preview and execution rolls back to terminal failed
    const prop4 = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { status: 'open', property_id: 2 },
        values: { priority: 'medium' },
        reason: 'Reprioritize property 2 open tickets',
      },
      admin,
      catalog,
      adapter
    );
    assert.equal(prop4.expectedAffectedRows, 2);
    store.approveMutation(prop4.id, admin, 'Approved');
    // Mutate ticket 3 directly via another approved change so only 1 open ticket remains on property 2
    const sideProp = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 3 },
        values: { status: 'resolved' },
        reason: 'Close ticket 3 early',
      },
      admin,
      catalog,
      adapter
    );
    await store.approveAndExecuteMutation(sideProp.id, admin, adapter);

    await assert.rejects(
      () => store.executeApprovedMutation(prop4.id, admin, adapter),
      /Row-count drift detected/i
    );
    const drifted = store.getApprovalById(prop4.id)!;
    assert.equal(drifted.status, 'failed');
    // Ticket 5 priority remained unchanged ('high') due to rollback
    const ticket5 = await adapter.executeRead('SELECT priority FROM maintenance_tickets WHERE id = ?', [5]);
    assert.equal(ticket5.rows[0].priority, 'high');

    // Failed approval is terminal and cannot be re-executed
    await assert.rejects(() => store.executeApprovedMutation(prop4.id, admin, adapter), PolicyError);

    // Multi-region proposal (status='open' spans region 1 and region 2) must NOT leak to regional_manager
    const multiProp = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { status: 'open' },
        values: { priority: 'medium' },
        reason: 'Multi-region open ticket review',
      },
      admin,
      catalog,
      adapter
    );
    assert.equal(multiProp.targetRegionId, null);
    assert.ok(!store.listApprovals(r1).items.some((a) => a.id === multiProp.id));
    assert.ok(!store.listApprovals(r2).items.some((a) => a.id === multiProp.id));

    // Region-scoped analyst only sees approvals for their assigned region
    const scopedAnalyst = validatePrincipal('analyst', 2);
    assert.ok(!store.listApprovals(scopedAnalyst).items.some((a) => a.targetRegionId === 1));

    // Async overlapping concurrent execution invokes executeApprovedWrite at most once
    const asyncProp = await store.proposeMutation(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 5 },
        values: { status: 'in_progress' },
        reason: 'Async concurrency lock test',
      },
      admin,
      catalog,
      adapter
    );
    store.approveMutation(asyncProp.id, admin, 'Approved');
    let writeCalls = 0;
    const delayedAdapter = {
      ...adapter,
      dialect: adapter.dialect,
      databaseLabel: adapter.databaseLabel,
      databaseIdentity: adapter.databaseIdentity,
      introspect: () => adapter.introspect(),
      executeRead: (...args: Parameters<typeof adapter.executeRead>) => adapter.executeRead(...args),
      explainRead: (...args: Parameters<typeof adapter.explainRead>) => adapter.explainRead(...args),
      quoteIdentifier: (id: string) => adapter.quoteIdentifier(id),
      formatPlaceholder: (idx: number) => adapter.formatPlaceholder(idx),
      close: () => adapter.close(),
      async executeApprovedWrite(sql: string, params: unknown[], opts?: { expectedAffectedRows?: number }) {
        writeCalls += 1;
        await new Promise((r) => setTimeout(r, 30));
        return adapter.executeApprovedWrite(sql, params, opts);
      },
    };
    const [a1, a2] = await Promise.allSettled([
      store.executeApprovedMutation(asyncProp.id, admin, delayedAdapter),
      store.executeApprovedMutation(asyncProp.id, admin, delayedAdapter),
    ]);
    assert.equal(writeCalls, 1);
    assert.equal([a1, a2].filter((r) => r.status === 'fulfilled').length, 1);
    assert.equal([a1, a2].filter((r) => r.status === 'rejected').length, 1);
  } finally {
    await adapter.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
