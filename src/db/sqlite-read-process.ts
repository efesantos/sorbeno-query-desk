import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

// Runs one read-only query in its own process. SQLite steps are synchronous native calls that a
// worker thread cannot interrupt, so the parent enforces the timeout by killing this process.

export interface ReadProcessPayload {
  dbPath: string;
  sql: string;
  params: unknown[];
  rowLimit: number;
}

export type ReadProcessMessage =
  | { type: 'started' }
  | {
      type: 'result';
      columns: string[];
      rows: Array<Record<string, unknown>>;
      durationMs: number;
      truncated: boolean;
    }
  | { type: 'error'; error: string };

function send(message: ReadProcessMessage, done: () => void): void {
  process.send!(message, undefined, undefined, done);
}

function runQuery(payload: ReadProcessPayload): ReadProcessMessage {
  let db: DatabaseSync | null = null;
  try {
    const start = performance.now();
    db = new DatabaseSync(payload.dbPath, { readOnly: true });
    db.exec('PRAGMA query_only = ON;');
    const stmt = db.prepare(payload.sql);
    const rows: Array<Record<string, unknown>> = [];
    let truncated = false;
    for (const row of stmt.iterate(...(payload.params as SQLInputValue[]))) {
      if (rows.length >= payload.rowLimit) {
        truncated = true;
        break;
      }
      rows.push({ ...(row as Record<string, unknown>) });
    }
    return {
      type: 'result',
      columns: rows.length > 0 ? Object.keys(rows[0]) : stmt.columns().map((c) => c.name),
      rows,
      durationMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
      truncated,
    };
  } catch (err) {
    return { type: 'error', error: err instanceof Error ? err.message : String(err) };
  } finally {
    db?.close();
  }
}

process.once('message', (payload: ReadProcessPayload) => {
  // Start only after the parent has been told, so its timer measures the query and not process startup.
  send({ type: 'started' }, () => {
    send(runQuery(payload), () => process.exit(0));
  });
});
