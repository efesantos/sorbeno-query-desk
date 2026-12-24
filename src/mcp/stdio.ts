import { createInterface } from 'node:readline';
import { resolve } from 'node:path';
import { createConfiguredAdapter } from '../db/configure.js';
import { validatePrincipal } from '../governance/policy.js';
import { GovernanceStore } from '../governance/store.js';
import { sanitizeErrorMessage } from '../server/security.js';
import { McpHandler } from './server.js';
import type { JsonRpcRequest } from '../types.js';

function parseArg(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  return undefined;
}

async function main(): Promise<void> {
  const roleArg = parseArg('--role') ?? process.env.QUERY_DESK_MCP_ROLE ?? 'analyst';
  const regionArg = parseArg('--region') ?? process.env.QUERY_DESK_MCP_REGION;
  const sqlitePath = parseArg('--db');
  const statePath = resolve(parseArg('--state-db') ?? process.env.QUERY_DESK_STATE_DB_PATH ?? './data/query-desk-state.sqlite');

  const principal = validatePrincipal(roleArg, regionArg);

  const adapter = await createConfiguredAdapter(
    sqlitePath ? { QUERY_DESK_DB_DIALECT: 'sqlite', QUERY_DESK_SQLITE_PATH: sqlitePath } : process.env
  );
  const store = new GovernanceStore(statePath);

  try {
    const catalog = await adapter.introspect();
    const handler = new McpHandler(adapter, store, catalog);

    const rl = createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
    });

    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) continue;

      let req: JsonRpcRequest;
      try {
        req = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error: invalid JSON.' },
          })}\n`
        );
        continue;
      }

      try {
        const res = await handler.handleRequest(req, principal);
        if (res !== null) {
          process.stdout.write(`${JSON.stringify(res)}\n`);
        }
      } catch (err) {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: req?.id ?? null,
            error: {
              code: -32603,
              message: sanitizeErrorMessage(err),
            },
          })}\n`
        );
      }
    }
  } finally {
    await adapter.close();
    store.close();
  }
}

main().catch((err) => {
  process.stderr.write(`Sorbeno Query Desk MCP stdio startup failed: ${sanitizeErrorMessage(err)}\n`);
  process.exit(1);
});
