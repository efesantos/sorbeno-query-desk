# Sorbeno Query Desk

Created: 2026-12-23, 22h:01min (Europe/Amsterdam)
Last modified: 2026-12-23, 22h:33min (Europe/Amsterdam)

Sorbeno Query Desk is a clean-room, self-hosted, local-only database-to-MCP and business intelligence workspace published by **Sorbeno** (`info@getsorbeno.com`).

Point Sorbeno Query Desk at a SQL database to automatically introspect its schema (tables, columns, types, primary keys, foreign keys, and relationships), expose a governed Model Context Protocol (MCP) server with role-based and row-level permissions plus a single-use mutation approval queue, render auto-generated executive BI dashboards, and run a local cited natural-language SQL analyst with dry-run query previews and strict cost guardrails.

> **Local use only.** Sorbeno Query Desk has no login. It binds to `127.0.0.1`, and the role selector is a demonstration of policy, not authentication: any process on your machine can claim any role, including `admin`. Do not expose it to a network or put it behind a reverse proxy. See [Security Model](#security-model).

## Verification Status

| Component | Status |
|---|---|
| SQLite | Covered by the automated unit and browser tests |
| Postgres and MySQL adapters | Automated tests use fake drivers only. One manual smoke test passed on the PGlite build of Postgres and on MySQL 8.4. Treat as experimental |
| Docker image and compose file | Not yet built or run. Reviewed by reading only |

## Capabilities

- **Database Connection and Schema Introspection:** Connects out of the box to a deterministic synthetic SQLite property-portfolio database (`data/demo-portfolio.sqlite`) using Node.js 24 built-in `node:sqlite`, and includes `PostgresAdapter` and `MysqlAdapter` behind a shared `DatabaseAdapter` contract with optional dynamic driver loading (`pg` or `mysql2`).
- **Governed MCP Server (Stdio and Loopback HTTP):** Exposes JSON-RPC 2.0 over local stdio (`npm run mcp:stdio`) and loopback HTTP (`POST /mcp`) with schema-derived read tools (`schema_overview`, `query_table`, `aggregate_table`, `list_approvals`), mutation proposal (`propose_mutation`), and schema resources (`query-desk://schema/...`). Approval, rejection, and execution are not MCP tools; they happen in the web Approval Queue.
- **Auto-Generated Executive BI Dashboards:** Synthesizes KPI summary cards, monthly time-series charts, category breakdown charts, and entity-coverage tables live from any introspected schema while enforcing caller RBAC and row-level security.
- **Cited Local Natural-Language SQL Analyst:** Translates natural-language questions into read-only SQL deterministically at zero API cost, shows a dry-run preview (`EXPLAIN QUERY PLAN`, parameterised SQL, guardrails, and citations) that the web UI requires before execution, refuses questions whose joins would count rows more than once, and cites exact tables, columns, foreign-key relationships, and policy filters.
- **Optional BYOK Provider Hook (Off by Default, API Only):** Sends the question and role-filtered schema names, never rows, to an endpoint you configure. The web UI has no control for it; API callers pass `useByok: true`. Disabled by default (`QUERY_DESK_BYOK_ENABLED=false`), configured only via server environment variables, never required, and validated through the exact same read-only guardrails and RLS shadowing CTEs if enabled.

## Requirements

- Node.js 24 or newer (uses built-in `node:sqlite`, `node:http`, `node:crypto`, `node:child_process`, `node:test`)
- Google Chrome installed locally (only required for running the headless E2E test suite)

## Local Setup and Run

```bash
npm install
npm run build
npm start
```

Open `http://127.0.0.1:3410` in your browser. On first startup, Sorbeno Query Desk automatically creates the synthetic demo SQLite database at `data/demo-portfolio.sqlite` (using fictional entities and `@example.com` email addresses) and the local approval queue and audit database at `data/query-desk-state.sqlite`.

To change settings, copy `.env.example` to `.env`; `npm start` and `npm run mcp:stdio` load it automatically.

### Running the Local Stdio MCP Server

```bash
npm run mcp:stdio -- --role regional_manager --region 1
```

Available flags: `--role <executive|analyst|regional_manager|admin>`, `--region <positive integer>`, `--db <sqlite path>`, `--state-db <state sqlite path>`. Without `--db`, the server uses the same `QUERY_DESK_*` database settings as the web workspace. Whoever launches the process chooses its role.

### Self-Hosting with Docker (Loopback Only)

```bash
docker compose up --build
```

The included `docker-compose.yml` publishes strictly `127.0.0.1:3410:3410`, runs as the non-root `node` user with `no-new-privileges:true` and `cap_drop: ALL`, keeps BYOK disabled, and stores data in a named volume. Keep the `127.0.0.1:` prefix on the port mapping: without it Docker publishes the unauthenticated workspace to your network. The image contains no Postgres or MySQL driver.

### Connecting to Postgres or MySQL (Optional)

Sorbeno Query Desk ships with zero production npm dependencies. To use `PostgresAdapter` or `MysqlAdapter` against your own local instance, install the corresponding MIT-licensed driver (`npm install pg` or `npm install mysql2`), set `QUERY_DESK_DB_DIALECT=postgres` or `QUERY_DESK_DB_DIALECT=mysql`, and supply `QUERY_DESK_DATABASE_URL` in `.env` (never commit credentials). Give Sorbeno Query Desk a database account with the least privilege you need: a read-only account blocks every write regardless of approvals. MySQL needs version 8.0 or newer.

Tables and columns whose names are not plain identifiers (letters, digits, underscores) are left out of the schema. Row-level scoping looks for a `region_id` column or a foreign-key path to one, and restricted columns are defined for the demo schema in `src/governance/policy.ts`. Review that file before using your own data: **no column of your own schema is restricted by default.**

## Running Tests

```bash
# Compile TypeScript (server, core, tests, and browser UI)
npm run build

# Run full unit, security, and Postgres/MySQL contract tests
npm run test:unit

# Run full headless Chrome E2E verification (desktop 1440x900 and mobile 390x844)
npm run test:e2e

# Run everything
npm test
```

## Security Model

### What Sorbeno Query Desk does not do

- **No authentication.** Roles come from request headers or launch flags. With role switching on (the default for `npm start` and the compose file), any local process, including an AI agent with shell or HTTP access, can act as `admin` and approve its own proposals. The approval queue stops an agent that is limited to the MCP tools; it does not stop one that can call the web API.
- **Turning role switching off** (`QUERY_DESK_ALLOW_HEADER_ROLE_SWITCH=false`) fixes the web UI to the read-only `executive` role and HTTP MCP to `QUERY_DESK_MCP_ROLE`. Approvals are then unavailable.
- **OIDC, SAML, and any multi-user or network deployment are deferred.** They are a precondition for using Sorbeno Query Desk beyond one trusted machine.
- **The state database is trusted.** The approval hash is not keyed. It catches accidental or partial edits, not someone who can rewrite `query-desk-state.sqlite`.

### What Sorbeno Query Desk enforces

- **Read-only by default:** SQLite reads use a `readOnly: true` (`PRAGMA query_only = ON`) connection. Postgres and MySQL reads run in read-only transactions.
- **Single-use approvals:** `UPDATE` and `DELETE` proposals need `where` predicates and may match at most 25 rows. The preview, statement, parameters, row count, and target database are bound with SHA-256. Execution needs the `admin` role, claims the approval atomically, and rolls back if the affected row count differs from the preview. Rows changed by triggers or `ON DELETE CASCADE` are neither previewed nor counted.
- **Roles, columns, and rows:** Four roles (`executive`, `analyst`, `regional_manager`, `admin`). Restricted columns are removed from default reads and rejected when named. Regional scope is applied through foreign keys, and custom SQL only sees per-table CTEs that already have rows and columns filtered. Tables with no path to a region are withheld from scoped roles.
- **Custom SQL guardrails:** One `SELECT` over allowlisted tables. Comments, multiple statements, subqueries, set operators, DDL, DML, `PRAGMA`, table operands to `IN`, joins without a condition, and functions outside a short allowlist are rejected. Results are capped at 100 rows by default and 500 at most.
- **Timeouts:** SQLite analyst queries run in a separate process that is killed at the timeout, at most four at once. SQLite dashboard and MCP table reads run in the server process, so a scan of a very large table can block it. Postgres and MySQL use server-side statement timeouts.
- **Loopback HTTP hardening:** Refuses non-loopback binds unless `QUERY_DESK_ALLOW_CONTAINER_BIND=true`, checks the exact `Host` header, blocks cross-origin and cross-site mutating requests and non-JSON bodies, and sends a strict Content-Security-Policy with no inline scripts and `X-Robots-Tag: noindex, nofollow`. These protect against hostile web pages, not against local processes.

## Privacy Model and Disclaimer

- **Local-First, Zero Telemetry:** Sorbeno Query Desk runs completely locally with zero analytics, zero third-party CDNs, zero external fonts, and zero outbound network calls by default.
- **Synthetic Demo Data Only:** All demo fixtures use fictional companies and `@example.com` addresses. Never connect development or test runs to real production databases.
- **Informational Notice:** Sorbeno Query Desk dashboards and SQL analyst answers are informational only and make no legal, tax, accounting, or statutory certification claims.

## License

MIT. See [LICENSE](LICENSE).

## Contact

Published by **Sorbeno**. For questions or security reports, contact `info@getsorbeno.com`.

## Legal, Privacy, and Security Notices

- **Read-only local BI and MCP:** Sorbeno Query Desk binds to `127.0.0.1` with no built-in user authentication. Never expose its HTTP port directly to the public internet without your own reverse proxy, TLS, and access control.
- **Database governance:** The deploying organization is responsible for read-only database credentials, row-level scoping, and data protection compliance.
- **Docker note:** Docker files are provided for community and CI-verified builds (`.github/workflows/docker-smoke.yml`). Base image `node:24-slim` is governed by its upstream licenses.
- **License:** Released under the MIT License, provided "AS IS" without warranty of any kind. Contact: Sorbeno Team <info@getsorbeno.com>.
