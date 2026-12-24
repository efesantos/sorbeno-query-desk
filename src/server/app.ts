import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  ByokConfig,
  JsonRpcRequest,
  MutationOperation,
  PrincipalContext,
  SchemaCatalog,
} from '../types.js';
import type { DatabaseAdapter } from '../db/adapter.js';
import {
  PolicyError,
  describePrincipalScope,
  getRolePolicyMatrix,
  validatePrincipal,
} from '../governance/policy.js';
import { GuardrailError } from '../governance/guardrails.js';
import { GovernanceStore } from '../governance/store.js';
import { McpHandler } from '../mcp/server.js';
import { DashboardEngine, INFORMATIONAL_DISCLAIMER } from '../bi/dashboard.js';
import { SqlAnalyst } from '../analyst/nl-sql.js';
import { ByokError, loadByokConfigFromEnv } from '../analyst/byok.js';
import {
  SecurityError,
  applySecurityHeaders,
  assertLoopbackHost,
  isValidHostHeader,
  readJsonBody,
  sanitizeErrorMessage,
  validateMutatingRequest,
} from './security.js';

export interface QueryDeskServerOptions {
  adapter: DatabaseAdapter;
  store: GovernanceStore;
  host?: string;
  port?: number;
  allowHeaderRoleSwitch?: boolean;
  pinnedMcpPrincipal?: PrincipalContext;
  byokConfig?: ByokConfig;
  uiDir?: string;
  env?: NodeJS.ProcessEnv;
}

export interface QueryDeskInstance {
  server: Server;
  host: string;
  port: number;
  url: string;
  catalog: SchemaCatalog;
  adapter: DatabaseAdapter;
  store: GovernanceStore;
  mcpHandler: McpHandler;
  dashboardEngine: DashboardEngine;
  analyst: SqlAnalyst;
  close(): Promise<void>;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export async function createQueryDeskServer(
  options: QueryDeskServerOptions
): Promise<QueryDeskInstance> {
  const env = options.env ?? process.env;
  const host = assertLoopbackHost(options.host ?? env.QUERY_DESK_HOST ?? '127.0.0.1', env);
  const requestedPort = options.port ?? Number(env.QUERY_DESK_PORT ?? 3410);
  const defaultRoleSwitch = env.NODE_ENV === 'production' ? 'false' : 'true';
  const allowHeaderRoleSwitch =
    options.allowHeaderRoleSwitch ??
    String(env.QUERY_DESK_ALLOW_HEADER_ROLE_SWITCH ?? defaultRoleSwitch).toLowerCase() === 'true';

  const pinnedMcpPrincipal =
    options.pinnedMcpPrincipal ??
    validatePrincipal(env.QUERY_DESK_MCP_ROLE ?? 'analyst', env.QUERY_DESK_MCP_REGION ?? undefined);

  const byokConfig = options.byokConfig ?? loadByokConfigFromEnv(env);
  const catalog = await options.adapter.introspect();
  const mcpHandler = new McpHandler(options.adapter, options.store, catalog);
  const dashboardEngine = new DashboardEngine(options.adapter);
  const analyst = new SqlAnalyst(options.adapter, options.store, byokConfig);

  const uiDir = options.uiDir ?? fileURLToPath(new URL('../ui', import.meta.url));
  const uiAssets = {
    html: readFileSync(resolve(uiDir, 'index.html'), 'utf8'),
    css: readFileSync(resolve(uiDir, 'styles.css'), 'utf8'),
    js: readFileSync(resolve(uiDir, 'app.js'), 'utf8'),
  };

  let boundPort = requestedPort;

  const resolveRequestPrincipal = (req: IncomingMessage, isMcpRoute: boolean): PrincipalContext => {
    const rawRole = req.headers['x-query-desk-role'];
    const rawRegion = req.headers['x-query-desk-region'];

    if (isMcpRoute && !allowHeaderRoleSwitch) {
      return pinnedMcpPrincipal;
    }
    if (!allowHeaderRoleSwitch && rawRole !== undefined) {
      throw new PolicyError(
        'Header-based role switching is disabled by server configuration.',
        403,
        'ROLE_SWITCH_DISABLED'
      );
    }

    const roleStr = Array.isArray(rawRole) ? rawRole[0] : rawRole;
    const regionStr = Array.isArray(rawRegion) ? rawRegion[0] : rawRegion;

    if (isMcpRoute && roleStr === undefined) {
      return pinnedMcpPrincipal;
    }
    return validatePrincipal(roleStr, regionStr);
  };

  const server = createServer(async (req, res) => {
    applySecurityHeaders(res);

    try {
      if (!isValidHostHeader(req.headers.host, boundPort)) {
        sendJson(res, 403, {
          error: 'Forbidden Host header.',
          code: 'INVALID_HOST',
        });
        return;
      }

      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', `http://127.0.0.1:${boundPort}`);
      const pathname = url.pathname;

      if (MUTATING_METHODS.has(method)) {
        validateMutatingRequest(req, boundPort);
      }

      // Static UI assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.end(uiAssets.html);
        return;
      }
      if (method === 'GET' && pathname === '/assets/styles.css') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/css; charset=utf-8');
        res.end(uiAssets.css);
        return;
      }
      if (method === 'GET' && pathname === '/assets/app.js') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(uiAssets.js);
        return;
      }
      if (method === 'GET' && pathname === '/favicon.ico') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0f766e"/><text x="16" y="22" text-anchor="middle" font-family="sans-serif" font-size="18" font-weight="700" fill="#ffffff">M</text></svg>'
        );
        return;
      }

      // Health endpoint (sanitized, no credentials)
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          status: 'ok',
          service: 'Sorbeno Query Desk',
          dialect: catalog.dialect,
          databaseLabel: catalog.databaseLabel,
          tableCount: catalog.tables.length,
        });
        return;
      }

      // MCP Loopback HTTP JSON-RPC
      if (method === 'POST' && pathname === '/mcp') {
        const principal = resolveRequestPrincipal(req, true);
        let body: JsonRpcRequest;
        try {
          body = (await readJsonBody(req)) as unknown as JsonRpcRequest;
        } catch (err) {
          if (err instanceof SecurityError && (err.code === 'INVALID_JSON' || err.code === 'INVALID_JSON_OBJECT')) {
            sendJson(res, 200, {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: err.message },
            });
            return;
          }
          throw err;
        }
        const rpcRes = await mcpHandler.handleRequest(body, principal);
        if (rpcRes === null) {
          res.statusCode = 204;
          res.end();
          return;
        }
        sendJson(res, 200, rpcRes);
        return;
      }

      const principal = resolveRequestPrincipal(req, false);

      if (method === 'GET' && pathname === '/api/workspace') {
        sendJson(res, 200, {
          service: 'Sorbeno Query Desk',
          vendor: 'Sorbeno',
          contact: 'info@getsorbeno.com',
          dialect: catalog.dialect,
          databaseLabel: catalog.databaseLabel,
          principal,
          scopeDescription: describePrincipalScope(principal),
          disclaimer: INFORMATIONAL_DISCLAIMER,
          byok: analyst.getByokStatus(),
          roles: getRolePolicyMatrix(),
          roleSwitchEnabled: allowHeaderRoleSwitch,
          mcpEndpoints: {
            httpJsonRpc: '/mcp',
            stdioCommand: 'npm run mcp:stdio -- --role analyst',
          },
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/schema') {
        sendJson(res, 200, mcpHandler.buildFilteredSchemaOverview(principal));
        return;
      }

      if (method === 'GET' && pathname === '/api/dashboard') {
        const freshCatalog = await options.adapter.introspect();
        mcpHandler.updateCatalog(freshCatalog);
        const model = await dashboardEngine.buildDashboard(freshCatalog, principal);
        sendJson(res, 200, model);
        return;
      }

      if (method === 'POST' && pathname === '/api/analyst/preview') {
        const body = await readJsonBody(req);
        const mode = body.mode === 'custom_sql' ? 'custom_sql' : 'natural_language';
        const rowLimit = typeof body.rowLimit === 'number' ? body.rowLimit : undefined;
        const timeoutMs = typeof body.timeoutMs === 'number' ? body.timeoutMs : undefined;
        const useByok = body.useByok === true;

        const preview =
          mode === 'custom_sql'
            ? await analyst.previewCustomSql(String(body.sql ?? ''), mcpHandler.getCatalog(), principal, {
                rowLimit,
                timeoutMs,
              })
            : await analyst.previewQuestion(String(body.question ?? ''), mcpHandler.getCatalog(), principal, {
                rowLimit,
                timeoutMs,
                useByok,
              });
        sendJson(res, 200, preview);
        return;
      }

      if (method === 'POST' && pathname === '/api/analyst/execute') {
        const body = await readJsonBody(req);
        const mode = body.mode === 'custom_sql' ? 'custom_sql' : 'natural_language';
        const result = await analyst.executeQuery(
          {
            mode,
            question: typeof body.question === 'string' ? body.question : undefined,
            sql: typeof body.sql === 'string' ? body.sql : undefined,
            rowLimit: typeof body.rowLimit === 'number' ? body.rowLimit : undefined,
            timeoutMs: typeof body.timeoutMs === 'number' ? body.timeoutMs : undefined,
            useByok: body.useByok === true,
          },
          mcpHandler.getCatalog(),
          principal
        );
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/approvals') {
        sendJson(res, 200, options.store.listApprovals(principal));
        return;
      }

      if (method === 'POST' && pathname === '/api/approvals/propose') {
        const body = await readJsonBody(req);
        const record = await options.store.proposeMutation(
          {
            table: String(body.table ?? ''),
            operation: String(body.operation ?? '') as MutationOperation,
            values:
              body.values && typeof body.values === 'object'
                ? (body.values as Record<string, string | number | boolean | null>)
                : undefined,
            where:
              body.where && typeof body.where === 'object'
                ? (body.where as Record<string, string | number | boolean | null>)
                : undefined,
            reason: String(body.reason ?? ''),
          },
          principal,
          mcpHandler.getCatalog(),
          options.adapter
        );
        sendJson(res, 201, record);
        return;
      }

      const approvalActionMatch = pathname.match(
        /^\/api\/approvals\/([A-Za-z0-9-]+)\/(approve|reject|execute)$/
      );
      if (method === 'POST' && approvalActionMatch) {
        const [, approvalId, action] = approvalActionMatch;
        const body = await readJsonBody(req);
        const reason = typeof body.reason === 'string' ? body.reason : '';

        if (action === 'approve') {
          const updated = options.store.approveMutation(approvalId, principal, reason || 'Approved in Web UI');
          sendJson(res, 200, updated);
          return;
        }
        if (action === 'reject') {
          const updated = options.store.rejectMutation(approvalId, principal, reason);
          sendJson(res, 200, updated);
          return;
        }
        const executed = await options.store.executeApprovedMutation(
          approvalId,
          principal,
          options.adapter
        );
        sendJson(res, 200, executed);
        return;
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const events = options.store.listAuditEvents(principal, 100);
        sendJson(res, 200, { events });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      if (
        err instanceof SecurityError ||
        err instanceof PolicyError ||
        err instanceof GuardrailError ||
        err instanceof ByokError
      ) {
        sendJson(res, err.statusCode, {
          error: sanitizeErrorMessage(err),
          code: err.code,
        });
        return;
      }
      sendJson(res, 500, {
        error: sanitizeErrorMessage(err),
        code: 'INTERNAL_ERROR',
      });
    }
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(requestedPort, host, () => {
      server.removeListener('error', rejectListen);
      resolveListen();
    });
  });

  const addr = server.address() as AddressInfo;
  boundPort = addr.port;
  const displayHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;

  return {
    server,
    host,
    port: boundPort,
    url: `http://${displayHost}:${boundPort}`,
    catalog,
    adapter: options.adapter,
    store: options.store,
    mcpHandler,
    dashboardEngine,
    analyst,
    async close(): Promise<void> {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}
