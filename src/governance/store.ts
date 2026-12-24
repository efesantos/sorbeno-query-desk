import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type {
  ApprovalPreview,
  ApprovalRecord,
  ApprovalStatus,
  AuditEvent,
  DbDialect,
  MutationOperation,
  MutationProposalInput,
  PrincipalContext,
  RedactedApprovalSummary,
  RoleName,
  SchemaCatalog,
  TableSchema,
} from '../types.js';
import {
  type DatabaseAdapter,
  assertColumnAllowed,
  getTableOrThrow,
} from '../db/adapter.js';
import {
  PolicyError,
  ROLE_DEFINITIONS,
  assertCanApproveMutation,
  assertCanProposeMutation,
  compileRlsPredicate,
  findRlsPath,
  getAllowedColumns,
  getDeniedColumns,
} from './policy.js';

export const MAX_MUTATION_AFFECTED_ROWS = 25;

export function computeStatementHash(payload: {
  dialect: DbDialect;
  table: string;
  operation: MutationOperation;
  sql: string;
  params: unknown[];
  expectedAffectedRows: number;
  databaseIdentity: string;
}): string {
  const canonical = JSON.stringify({
    dialect: payload.dialect,
    table: payload.table,
    operation: payload.operation,
    sql: payload.sql,
    params: payload.params,
    expectedAffectedRows: payload.expectedAffectedRows,
    databaseIdentity: payload.databaseIdentity,
  });
  return createHash('sha256').update(canonical).digest('hex');
}

export class GovernanceStore {
  private readonly db: DatabaseSync;

  constructor(stateDbPath: string) {
    mkdirSync(dirname(stateDbPath), { recursive: true });
    this.db = new DatabaseSync(stateDbPath);
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS approval_requests (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        dialect TEXT NOT NULL,
        database_identity TEXT NOT NULL,
        requested_by_role TEXT NOT NULL,
        requested_by_region_id INTEGER,
        target_table TEXT NOT NULL,
        target_region_id INTEGER,
        operation TEXT NOT NULL,
        sql_statement TEXT NOT NULL,
        params_json TEXT NOT NULL,
        expected_affected_rows INTEGER NOT NULL,
        statement_hash TEXT NOT NULL,
        preview_json TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL,
        reviewed_by TEXT,
        reviewed_at TEXT,
        decision_reason TEXT,
        executed_at TEXT,
        execution_result_json TEXT
      );

      CREATE TABLE IF NOT EXISTS audit_log (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        role TEXT NOT NULL,
        region_id INTEGER,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        outcome TEXT NOT NULL,
        detail TEXT NOT NULL
      );
    `);
  }

  public close(): void {
    this.db.close();
  }

  public appendAuditEvent(
    principal: PrincipalContext,
    action: string,
    target: string,
    outcome: 'allowed' | 'denied' | 'error',
    detail: string
  ): AuditEvent {
    const event: AuditEvent = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      role: principal.role,
      regionId: principal.regionId ?? null,
      action,
      target,
      outcome,
      detail,
    };
    this.db
      .prepare(
        `INSERT INTO audit_log (id, timestamp, role, region_id, action, target, outcome, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        event.id,
        event.timestamp,
        event.role,
        event.regionId,
        event.action,
        event.target,
        event.outcome,
        event.detail
      );
    return event;
  }

  public listAuditEvents(principal: PrincipalContext, limit = 100): AuditEvent[] {
    const def = ROLE_DEFINITIONS[principal.role];
    if (def.auditReadScope === 'none') {
      throw new PolicyError(
        `Role "${principal.role}" is not permitted to read raw governance audit logs.`,
        403,
        'AUDIT_READ_DENIED'
      );
    }

    const capped = Math.min(Math.max(1, limit), 200);
    let rows: Array<Record<string, unknown>>;
    if (def.auditReadScope === 'all') {
      rows = this.db
        .prepare('SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?')
        .all(capped) as Array<Record<string, unknown>>;
    } else if (principal.regionId !== undefined) {
      rows = this.db
        .prepare(
          'SELECT * FROM audit_log WHERE role = ? AND region_id = ? ORDER BY timestamp DESC LIMIT ?'
        )
        .all(principal.role, principal.regionId, capped) as Array<Record<string, unknown>>;
    } else {
      rows = this.db
        .prepare('SELECT * FROM audit_log WHERE role = ? ORDER BY timestamp DESC LIMIT ?')
        .all(principal.role, capped) as Array<Record<string, unknown>>;
    }

    return rows.map((r) => ({
      id: String(r.id),
      timestamp: String(r.timestamp),
      role: String(r.role) as RoleName,
      regionId: r.region_id === null || r.region_id === undefined ? null : Number(r.region_id),
      action: String(r.action),
      target: String(r.target),
      outcome: String(r.outcome) as 'allowed' | 'denied' | 'error',
      detail: String(r.detail),
    }));
  }

  public async proposeMutation(
    input: MutationProposalInput,
    principal: PrincipalContext,
    catalog: SchemaCatalog,
    adapter: DatabaseAdapter
  ): Promise<ApprovalRecord> {
    const denyProposal: (tableLabel: string, msg: string, statusCode?: number, code?: string) => never = (
      tableLabel,
      msg,
      statusCode = 400,
      code = 'PROPOSAL_DENIED'
    ) => {
      this.appendAuditEvent(principal, 'propose_mutation', tableLabel, 'denied', msg);
      throw new PolicyError(msg, statusCode, code);
    };

    if (!input.reason || input.reason.trim().length < 3) {
      denyProposal(input.table || 'unknown', 'Mutation proposal requires a non-empty reason (at least 3 characters).', 400, 'REASON_REQUIRED');
    }

    for (const [col, val] of [...Object.entries(input.values ?? {}), ...Object.entries(input.where ?? {})]) {
      if (val !== null && !['string', 'number', 'boolean'].includes(typeof val)) {
        denyProposal(
          input.table || 'unknown',
          `Value for "${col}" must be a string, number, boolean, or null.`,
          400,
          'INVALID_VALUE_TYPE'
        );
      }
    }

    let table: TableSchema;
    try {
      table = getTableOrThrow(catalog, input.table);
    } catch (err) {
      return denyProposal(input.table || 'unknown', (err as Error).message, 400, 'UNALLOWLISTED_TABLE');
    }

    try {
      assertCanProposeMutation(table.name, principal);
    } catch (err) {
      this.appendAuditEvent(principal, 'propose_mutation', table.name, 'denied', (err as Error).message);
      throw err;
    }

    const q = (ident: string) => adapter.quoteIdentifier(ident);
    const deniedCols = new Set(getDeniedColumns(table.name, principal));
    const pkCols = new Set(table.primaryKeys);

    const assertCol = (col: string): void => {
      try {
        assertColumnAllowed(table, col);
      } catch (err) {
        denyProposal(table.name, (err as Error).message, 400, 'UNALLOWLISTED_COLUMN');
      }
    };

    let sqlStatement = '';
    let params: unknown[] = [];
    let expectedAffectedRows = 0;
    let sampleRows: Array<Record<string, unknown>> = [];
    let targetRegionId: number | null = principal.regionId ?? null;

    if (input.operation === 'insert') {
      const values = input.values ?? {};
      const entries = Object.entries(values);
      if (entries.length === 0) {
        denyProposal(table.name, 'INSERT mutation requires non-empty values.', 400, 'EMPTY_VALUES');
      }
      for (const [col] of entries) {
        assertCol(col);
        if (deniedCols.has(col)) {
          denyProposal(table.name, `Cannot write to denied column "${table.name}.${col}".`, 403, 'COLUMN_DENIED');
        }
      }
      targetRegionId = await this.verifyWriteForeignKeysInRegion(
        table,
        values,
        principal,
        catalog,
        adapter
      );

      const colsSql = entries.map(([col]) => q(col)).join(', ');
      const placeholders = entries.map(() => '?').join(', ');
      sqlStatement = `INSERT INTO ${q(table.name)} (${colsSql}) VALUES (${placeholders})`;
      params = entries.map(([, val]) => val);
      expectedAffectedRows = 1;
      sampleRows = [values];
    } else if (input.operation === 'update' || input.operation === 'delete') {
      const whereEntries = Object.entries(input.where ?? {});
      if (whereEntries.length === 0) {
        denyProposal(
          table.name,
          `${input.operation.toUpperCase()} mutation requires at least one allowlisted equality predicate in "where".`,
          400,
          'EMPTY_WHERE_REJECTED'
        );
      }
      for (const [col] of whereEntries) {
        assertCol(col);
        if (deniedCols.has(col)) {
          denyProposal(table.name, `Cannot filter on denied column "${table.name}.${col}".`, 403, 'COLUMN_DENIED');
        }
      }

      const updateEntries = input.operation === 'update' ? Object.entries(input.values ?? {}) : [];
      let proposedFkRegion: number | null = null;
      if (input.operation === 'update') {
        if (updateEntries.length === 0) {
          denyProposal(table.name, 'UPDATE mutation requires non-empty values.', 400, 'EMPTY_VALUES');
        }
        for (const [col] of updateEntries) {
          assertCol(col);
          if (pkCols.has(col)) {
            denyProposal(table.name, `Updating primary key column "${table.name}.${col}" is forbidden.`, 400, 'PK_UPDATE_FORBIDDEN');
          }
          if (deniedCols.has(col)) {
            denyProposal(table.name, `Cannot write to denied column "${table.name}.${col}".`, 403, 'COLUMN_DENIED');
          }
        }
        proposedFkRegion = await this.verifyWriteForeignKeysInRegion(
          table,
          input.values ?? {},
          principal,
          catalog,
          adapter
        );
      }

      // Compile WHERE predicates + caller RLS predicate
      const whereParts: string[] = [];
      const whereParams: unknown[] = [];
      for (const [col, val] of whereEntries) {
        if (val === null) {
          whereParts.push(`${q(table.name)}.${q(col)} IS NULL`);
        } else {
          whereParts.push(`${q(table.name)}.${q(col)} = ?`);
          whereParams.push(val);
        }
      }

      const rls = compileRlsPredicate(table, principal, catalog, adapter.dialect, table.name, false);
      if (rls.clause) {
        whereParts.push(`(${rls.clause})`);
        whereParams.push(...rls.params);
      }
      const whereSql = whereParts.join(' AND ');

      // Dry-run preview query on read-only connection
      const allowedCols = getAllowedColumns(table, principal);
      const previewSelectCols = allowedCols.map((c) => `${q(table.name)}.${q(c)}`).join(', ');
      const countRes = await adapter.executeRead(
        `SELECT COUNT(*) AS cnt FROM ${q(table.name)} WHERE ${whereSql}`,
        whereParams
      );
      expectedAffectedRows = Number(countRes.rows[0]?.cnt ?? 0);

      if (expectedAffectedRows === 0) {
        denyProposal(
          table.name,
          `Dry-run preview matched 0 rows on "${table.name}" within caller scope; proposal rejected.`,
          400,
          'ZERO_ROWS_MATCHED'
        );
      }
      if (expectedAffectedRows > MAX_MUTATION_AFFECTED_ROWS) {
        denyProposal(
          table.name,
          `Dry-run preview matched ${expectedAffectedRows} rows on "${table.name}", exceeding max single-mutation cap (${MAX_MUTATION_AFFECTED_ROWS}).`,
          400,
          'AFFECTED_ROWS_CAP_EXCEEDED'
        );
      }

      const sampleRes = await adapter.executeRead(
        `SELECT ${previewSelectCols} FROM ${q(table.name)} WHERE ${whereSql} LIMIT 5`,
        whereParams
      );
      sampleRows = sampleRes.rows;

      // Determine single-region scope across ALL matched rows (multi-region -> null, admin-only)
      const matchedRegions = await this.resolveDistinctRegionsForWhere(
        table,
        whereSql,
        whereParams,
        catalog,
        adapter
      );
      if (proposedFkRegion !== null) {
        matchedRegions.add(proposedFkRegion);
      }
      if (principal.regionId !== undefined) {
        targetRegionId = principal.regionId;
      } else if (matchedRegions.size === 1) {
        targetRegionId = Array.from(matchedRegions)[0];
      } else {
        targetRegionId = null;
      }

      if (input.operation === 'update') {
        const setSql = updateEntries.map(([col]) => `${q(col)} = ?`).join(', ');
        const setParams = updateEntries.map(([, val]) => val);
        sqlStatement = `UPDATE ${q(table.name)} SET ${setSql} WHERE ${whereSql}`;
        params = [...setParams, ...whereParams];
      } else {
        sqlStatement = `DELETE FROM ${q(table.name)} WHERE ${whereSql}`;
        params = [...whereParams];
      }
    } else {
      denyProposal(table.name, `Unsupported mutation operation "${String(input.operation)}".`, 400, 'INVALID_OPERATION');
    }

    const statementHash = computeStatementHash({
      dialect: adapter.dialect,
      table: table.name,
      operation: input.operation,
      sql: sqlStatement,
      params,
      expectedAffectedRows,
      databaseIdentity: adapter.databaseIdentity,
    });

    const preview: ApprovalPreview = {
      expectedAffectedRows,
      sampleRows,
      proposedValues: input.values,
    };

    const record: ApprovalRecord = {
      id: randomUUID(),
      status: 'pending',
      dialect: adapter.dialect,
      databaseIdentity: adapter.databaseIdentity,
      requestedByRole: principal.role,
      requestedByRegionId: principal.regionId ?? null,
      targetTable: table.name,
      targetRegionId,
      operation: input.operation,
      sqlStatement,
      params,
      expectedAffectedRows,
      statementHash,
      preview,
      reason: input.reason.trim(),
      createdAt: new Date().toISOString(),
      reviewedBy: null,
      reviewedAt: null,
      decisionReason: null,
      executedAt: null,
      executionResult: null,
    };

    this.db
      .prepare(
        `INSERT INTO approval_requests (
          id, status, dialect, database_identity, requested_by_role, requested_by_region_id,
          target_table, target_region_id, operation, sql_statement, params_json,
          expected_affected_rows, statement_hash, preview_json, reason, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.id,
        record.status,
        record.dialect,
        record.databaseIdentity,
        record.requestedByRole,
        record.requestedByRegionId,
        record.targetTable,
        record.targetRegionId,
        record.operation,
        record.sqlStatement,
        JSON.stringify(record.params),
        record.expectedAffectedRows,
        record.statementHash,
        JSON.stringify(record.preview),
        record.reason,
        record.createdAt
      );

    this.appendAuditEvent(
      principal,
      'propose_mutation',
      table.name,
      'allowed',
      `Queued ${record.operation.toUpperCase()} approval ${record.id} (${expectedAffectedRows} row(s) previewed, hash ${record.statementHash.slice(0, 12)})`
    );

    return record;
  }

  public getApprovalById(id: string): ApprovalRecord | null {
    const row = this.db
      .prepare('SELECT * FROM approval_requests WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.hydrateApproval(row);
  }

  public listApprovals(
    principal: PrincipalContext
  ): { items: ApprovalRecord[]; summary?: RedactedApprovalSummary } {
    const def = ROLE_DEFINITIONS[principal.role];
    const allRows = this.db
      .prepare('SELECT * FROM approval_requests ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;
    const all = allRows.map((r) => this.hydrateApproval(r));

    if (def.approvalReadScope === 'all') {
      return { items: all };
    }

    if (def.approvalReadScope === 'redacted_summary') {
      const counts = {
        total: all.length,
        pending: all.filter((a) => a.status === 'pending').length,
        approved: all.filter((a) => a.status === 'approved').length,
        executed: all.filter((a) => a.status === 'executed').length,
        rejected: all.filter((a) => a.status === 'rejected').length,
        failed: all.filter((a) => a.status === 'failed').length,
      };
      return {
        items: [],
        summary: {
          ...counts,
          redacted: true,
          note: 'Executive Viewer receives redacted approval status counts only; SQL payloads and row previews require admin or scoped operational role.',
        },
      };
    }

    if (def.approvalReadScope === 'region') {
      return {
        items: all.filter(
          (a) =>
            a.targetRegionId !== null &&
            principal.regionId !== undefined &&
            a.targetRegionId === principal.regionId
        ),
      };
    }

    // analyst_tickets: only maintenance_tickets (plus region filter when analyst is region-scoped), with denied columns redacted
    const filtered = all
      .filter((a) => {
        if (a.targetTable !== 'maintenance_tickets') return false;
        if (principal.regionId !== undefined) {
          return a.targetRegionId !== null && a.targetRegionId === principal.regionId;
        }
        return true;
      })
      .map((a) => this.redactApprovalForRole(a, principal));
    return { items: filtered };
  }

  public approveMutation(
    id: string,
    principal: PrincipalContext,
    decisionReason = 'Approved by workspace administrator'
  ): ApprovalRecord {
    try {
      assertCanApproveMutation(principal);
    } catch (err) {
      this.appendAuditEvent(principal, 'approve_mutation', id, 'denied', (err as Error).message);
      throw err;
    }

    const existing = this.getApprovalById(id);
    if (!existing) {
      throw new PolicyError(`Approval request "${id}" not found.`, 404, 'APPROVAL_NOT_FOUND');
    }
    if (existing.status !== 'pending') {
      const msg = `Cannot approve request "${id}" in terminal or non-pending state "${existing.status}".`;
      this.appendAuditEvent(principal, 'approve_mutation', id, 'denied', msg);
      throw new PolicyError(msg, 409, 'INVALID_APPROVAL_STATE');
    }

    this.verifyHashOrThrow(existing, principal, 'approve_mutation');

    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'approved', reviewed_by = ?, reviewed_at = ?, decision_reason = ?
         WHERE id = ? AND status = 'pending' AND statement_hash = ?`
      )
      .run(
        principal.actorId ?? principal.role,
        now,
        decisionReason.trim() || 'Approved',
        id,
        existing.statementHash
      );

    if (Number(res.changes) !== 1) {
      throw new PolicyError(`Approval "${id}" state changed concurrently.`, 409, 'CONCURRENT_STATE_CHANGE');
    }

    this.appendAuditEvent(
      principal,
      'approve_mutation',
      existing.targetTable,
      'allowed',
      `Approved mutation ${id} (hash ${existing.statementHash.slice(0, 12)})`
    );

    return this.getApprovalById(id)!;
  }

  public rejectMutation(
    id: string,
    principal: PrincipalContext,
    decisionReason: string
  ): ApprovalRecord {
    try {
      assertCanApproveMutation(principal);
    } catch (err) {
      this.appendAuditEvent(principal, 'reject_mutation', id, 'denied', (err as Error).message);
      throw err;
    }

    const reason = decisionReason?.trim() ?? '';
    if (reason.length < 2) {
      throw new PolicyError('Rejection requires a decision reason.', 400, 'DECISION_REASON_REQUIRED');
    }

    const existing = this.getApprovalById(id);
    if (!existing) {
      throw new PolicyError(`Approval request "${id}" not found.`, 404, 'APPROVAL_NOT_FOUND');
    }
    if (existing.status !== 'pending' && existing.status !== 'approved') {
      const msg = `Cannot reject request "${id}" in terminal state "${existing.status}".`;
      this.appendAuditEvent(principal, 'reject_mutation', id, 'denied', msg);
      throw new PolicyError(msg, 409, 'INVALID_APPROVAL_STATE');
    }

    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'rejected', reviewed_by = ?, reviewed_at = ?, decision_reason = ?
         WHERE id = ? AND status IN ('pending', 'approved')`
      )
      .run(principal.actorId ?? principal.role, now, reason, id);

    if (Number(res.changes) !== 1) {
      throw new PolicyError(`Approval "${id}" could not be rejected (state changed).`, 409, 'CONCURRENT_STATE_CHANGE');
    }

    this.appendAuditEvent(
      principal,
      'reject_mutation',
      existing.targetTable,
      'allowed',
      `Rejected mutation ${id}: ${reason}`
    );

    return this.getApprovalById(id)!;
  }

  public async executeApprovedMutation(
    id: string,
    principal: PrincipalContext,
    adapter: DatabaseAdapter
  ): Promise<ApprovalRecord> {
    try {
      assertCanApproveMutation(principal);
    } catch (err) {
      this.appendAuditEvent(principal, 'execute_mutation', id, 'denied', (err as Error).message);
      throw err;
    }

    const existing = this.getApprovalById(id);
    if (!existing) {
      throw new PolicyError(`Approval request "${id}" not found.`, 404, 'APPROVAL_NOT_FOUND');
    }

    if (existing.status === 'executed') {
      const msg = `Single-use violation: approval "${id}" was already executed and cannot be replayed.`;
      this.appendAuditEvent(principal, 'execute_mutation', existing.targetTable, 'denied', msg);
      throw new PolicyError(msg, 409, 'SINGLE_USE_REPLAY_BLOCKED');
    }
    if (existing.status !== 'approved') {
      const msg = `Approval "${id}" is in state "${existing.status}" and cannot be executed (must be "approved").`;
      this.appendAuditEvent(principal, 'execute_mutation', existing.targetTable, 'denied', msg);
      throw new PolicyError(msg, 409, 'INVALID_APPROVAL_STATE');
    }

    // Verify cryptographic binding BEFORE claiming lock
    this.verifyHashOrThrow(existing, principal, 'execute_mutation');

    if (existing.databaseIdentity !== adapter.databaseIdentity) {
      const msg = `Approval "${id}" was granted for a different database and cannot be executed here.`;
      this.appendAuditEvent(principal, 'execute_mutation', existing.targetTable, 'denied', msg);
      throw new PolicyError(msg, 409, 'DATABASE_MISMATCH');
    }

    // Atomic single-use claim transition: approved -> executing
    const claim = this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'executing'
         WHERE id = ? AND status = 'approved' AND statement_hash = ?`
      )
      .run(id, existing.statementHash);

    if (Number(claim.changes) !== 1) {
      const msg = `Single-use lock conflict: approval "${id}" was already claimed or modified concurrently.`;
      this.appendAuditEvent(principal, 'execute_mutation', existing.targetTable, 'denied', msg);
      throw new PolicyError(msg, 409, 'SINGLE_USE_REPLAY_BLOCKED');
    }

    const executedAt = new Date().toISOString();
    try {
      const writeRes = await adapter.executeApprovedWrite(
        existing.sqlStatement,
        existing.params,
        { expectedAffectedRows: existing.expectedAffectedRows }
      );
      this.db
        .prepare(
          `UPDATE approval_requests
           SET status = 'executed', executed_at = ?, execution_result_json = ?
           WHERE id = ? AND status = 'executing'`
        )
        .run(
          executedAt,
          JSON.stringify({ rowsAffected: writeRes.rowsAffected }),
          id
        );

      this.appendAuditEvent(
        principal,
        'execute_mutation',
        existing.targetTable,
        'allowed',
        `Executed approved mutation ${id} (${writeRes.rowsAffected} row(s) affected, hash ${existing.statementHash.slice(0, 12)})`
      );
      return this.getApprovalById(id)!;
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      this.db
        .prepare(
          `UPDATE approval_requests
           SET status = 'failed', executed_at = ?, execution_result_json = ?
           WHERE id = ? AND status = 'executing'`
        )
        .run(
          executedAt,
          JSON.stringify({ rowsAffected: 0, error: errMsg }),
          id
        );
      this.appendAuditEvent(
        principal,
        'execute_mutation',
        existing.targetTable,
        'error',
        `Mutation ${id} failed and rolled back: ${errMsg}`
      );
      throw new PolicyError(errMsg, 409, 'EXECUTION_FAILED');
    }
  }

  public async approveAndExecuteMutation(
    id: string,
    principal: PrincipalContext,
    adapter: DatabaseAdapter,
    decisionReason = 'Approved and executed by workspace administrator'
  ): Promise<ApprovalRecord> {
    this.approveMutation(id, principal, decisionReason);
    return this.executeApprovedMutation(id, principal, adapter);
  }

  // Internal helper for tamper tests or integrity inspection
  public rawExecForVerificationOnly(sql: string, params: SQLInputValue[] = []): void {
    this.db.prepare(sql).run(...params);
  }

  private verifyHashOrThrow(
    record: ApprovalRecord,
    principal: PrincipalContext,
    action: string
  ): void {
    const recomputed = computeStatementHash({
      dialect: record.dialect,
      table: record.targetTable,
      operation: record.operation,
      sql: record.sqlStatement,
      params: record.params,
      expectedAffectedRows: record.expectedAffectedRows,
      databaseIdentity: record.databaseIdentity,
    });
    if (recomputed !== record.statementHash) {
      const msg = `Cryptographic binding mismatch on approval "${record.id}": stored statement, params, or expected row count was tampered with.`;
      this.appendAuditEvent(principal, action, record.targetTable, 'denied', msg);
      throw new PolicyError(msg, 409, 'HASH_MISMATCH');
    }
  }

  private async verifyWriteForeignKeysInRegion(
    table: TableSchema,
    values: Record<string, string | number | boolean | null>,
    principal: PrincipalContext,
    catalog: SchemaCatalog,
    adapter: DatabaseAdapter
  ): Promise<number | null> {
    let resolvedRegion: number | null = principal.regionId ?? null;

    if (values.region_id !== undefined && values.region_id !== null) {
      const valRegion = Number(values.region_id);
      if (principal.regionId !== undefined && valRegion !== principal.regionId) {
        const msg = `Cross-region mutation blocked: role "${principal.role}" (region ${principal.regionId}) cannot write region_id = ${valRegion}.`;
        this.appendAuditEvent(principal, 'propose_mutation', table.name, 'denied', msg);
        throw new PolicyError(msg, 403, 'CROSS_REGION_WRITE_DENIED');
      }
      resolvedRegion = valRegion;
    }

    for (const fk of table.foreignKeys) {
      const fkVal = values[fk.column];
      if (fkVal === undefined || fkVal === null) continue;

      const refTable = catalog.tables.find((t) => t.name === fk.referencedTable);
      if (!refTable) continue;

      const q = (ident: string) => adapter.quoteIdentifier(ident);
      // If principal is scoped, verify referenced FK target exists inside caller's RLS scope
      if (principal.regionId !== undefined) {
        const rls = compileRlsPredicate(refTable, principal, catalog, adapter.dialect, refTable.name, false);
        const whereSql = rls.clause
          ? `${q(refTable.name)}.${q(fk.referencedColumn)} = ? AND (${rls.clause})`
          : `${q(refTable.name)}.${q(fk.referencedColumn)} = ?`;
        const res = await adapter.executeRead(
          `SELECT COUNT(*) AS cnt FROM ${q(refTable.name)} WHERE ${whereSql}`,
          [fkVal, ...rls.params]
        );
        if (Number(res.rows[0]?.cnt ?? 0) === 0) {
          const msg = `Cross-region FK mutation blocked: ${table.name}.${fk.column}=${String(fkVal)} does not belong to region ${principal.regionId}.`;
          this.appendAuditEvent(principal, 'propose_mutation', table.name, 'denied', msg);
          throw new PolicyError(msg, 403, 'CROSS_REGION_FK_DENIED');
        }
        resolvedRegion = principal.regionId;
      } else if (refTable.columns.some((c) => c.name === 'region_id')) {
        const res = await adapter.executeRead(
          `SELECT ${q('region_id')} AS rid FROM ${q(refTable.name)} WHERE ${q(fk.referencedColumn)} = ? LIMIT 1`,
          [fkVal]
        );
        if (res.rows[0]?.rid !== undefined && res.rows[0]?.rid !== null) {
          resolvedRegion = Number(res.rows[0].rid);
        }
      }
    }

    return resolvedRegion;
  }

  private async resolveDistinctRegionsForWhere(
    table: TableSchema,
    whereSql: string,
    whereParams: unknown[],
    catalog: SchemaCatalog,
    adapter: DatabaseAdapter
  ): Promise<Set<number>> {
    const regions = new Set<number>();
    const path = findRlsPath(table.name, catalog);
    if (!path) return regions;

    const q = (ident: string) => adapter.quoteIdentifier(ident);
    let sql: string;
    if (path.kind === 'direct') {
      sql = `SELECT DISTINCT ${q(table.name)}.${q(path.column)} AS rid FROM ${q(table.name)} WHERE ${whereSql}`;
    } else {
      const joins: string[] = [];
      let prevAlias = q(table.name);
      let lastAlias = prevAlias;
      for (let idx = 0; idx < path.hops.length; idx += 1) {
        const hop = path.hops[idx];
        const alias = `_reg_${idx + 1}`;
        joins.push(
          `JOIN ${q(hop.toTable)} ${alias} ON ${alias}.${q(hop.toColumn)} = ${prevAlias}.${q(hop.fromColumn)}`
        );
        prevAlias = alias;
        lastAlias = alias;
      }
      sql = `SELECT DISTINCT ${lastAlias}.${q(path.anchorColumn)} AS rid FROM ${q(table.name)} ${joins.join(' ')} WHERE ${whereSql}`;
    }

    const res = await adapter.executeRead(sql, whereParams);
    for (const row of res.rows) {
      if (row.rid !== null && row.rid !== undefined) {
        regions.add(Number(row.rid));
      }
    }
    return regions;
  }

  private redactApprovalForRole(record: ApprovalRecord, principal: PrincipalContext): ApprovalRecord {
    const denied = new Set(getDeniedColumns(record.targetTable, principal));
    if (denied.size === 0) return record;
    const redactObj = (obj: Record<string, unknown>): Record<string, unknown> => {
      const copy: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(obj)) {
        copy[k] = denied.has(k) ? '[REDACTED]' : v;
      }
      return copy;
    };
    return {
      ...record,
      preview: {
        ...record.preview,
        sampleRows: record.preview.sampleRows.map(redactObj),
      },
    };
  }

  private hydrateApproval(row: Record<string, unknown>): ApprovalRecord {
    return {
      id: String(row.id),
      status: String(row.status) as ApprovalStatus,
      dialect: String(row.dialect) as DbDialect,
      databaseIdentity: String(row.database_identity),
      requestedByRole: String(row.requested_by_role) as RoleName,
      requestedByRegionId:
        row.requested_by_region_id === null || row.requested_by_region_id === undefined
          ? null
          : Number(row.requested_by_region_id),
      targetTable: String(row.target_table),
      targetRegionId:
        row.target_region_id === null || row.target_region_id === undefined
          ? null
          : Number(row.target_region_id),
      operation: String(row.operation) as MutationOperation,
      sqlStatement: String(row.sql_statement),
      params: JSON.parse(String(row.params_json)) as unknown[],
      expectedAffectedRows: Number(row.expected_affected_rows),
      statementHash: String(row.statement_hash),
      preview: JSON.parse(String(row.preview_json)) as ApprovalPreview,
      reason: String(row.reason),
      createdAt: String(row.created_at),
      reviewedBy: row.reviewed_by === null ? null : String(row.reviewed_by),
      reviewedAt: row.reviewed_at === null ? null : String(row.reviewed_at),
      decisionReason: row.decision_reason === null ? null : String(row.decision_reason),
      executedAt: row.executed_at === null ? null : String(row.executed_at),
      executionResult:
        row.execution_result_json === null
          ? null
          : (JSON.parse(String(row.execution_result_json)) as { rowsAffected: number; error?: string }),
    };
  }
}
