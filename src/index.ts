import { resolve } from 'node:path';
import { createConfiguredAdapter } from './db/configure.js';
import { GovernanceStore } from './governance/store.js';
import { createQueryDeskServer } from './server/app.js';
import { sanitizeErrorMessage } from './server/security.js';

async function main(): Promise<void> {
  const stateDbPath = resolve(process.env.QUERY_DESK_STATE_DB_PATH ?? './data/query-desk-state.sqlite');
  const adapter = await createConfiguredAdapter(process.env);
  const store = new GovernanceStore(stateDbPath);

  const app = await createQueryDeskServer({
    adapter,
    store,
    env: process.env,
  });

  process.stdout.write(
    `Sorbeno Query Desk listening at ${app.url} (dialect=${app.catalog.dialect}, tables=${app.catalog.tables.length}, byok=${app.analyst.getByokStatus().enabled ? 'enabled' : 'disabled'})\n`
  );

  const shutdown = async () => {
    await app.close();
    await adapter.close();
    store.close();
    process.exit(0);
  };

  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

main().catch((err) => {
  process.stderr.write(`Sorbeno Query Desk startup error: ${sanitizeErrorMessage(err)}\n`);
  process.exit(1);
});
