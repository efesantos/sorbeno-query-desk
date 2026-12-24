# Dependency Provenance and Licenses

Created: 2026-12-23, 22h:01min (Europe/Amsterdam)
Last modified: 2026-12-23, 22h:33min (Europe/Amsterdam)

Publisher: Sorbeno Team (`info@getsorbeno.com`)

Sorbeno Query Desk is built clean-room from public standards (SQL dialects and the Model Context Protocol JSON-RPC 2.0 specification) using Node.js 24 built-in modules (`node:sqlite`, `node:http`, `node:crypto`, `node:child_process`, `node:test`) with zero third-party production runtime dependencies.

## Production Runtime Dependencies

None (0 third-party packages). All server, SQLite storage, MCP JSON-RPC, governance, BI dashboard, and deterministic NL-to-SQL capabilities run on Node.js 24 built-in libraries (MIT License).

## Optional Self-Hosted Database Drivers (Not Bundled)

Operators pointing `QUERY_DESK_DB_DIALECT` at an external Postgres or MySQL database may optionally install compatible open-source drivers locally:

| Package | License | Purpose |
|---|---|---|
| `pg` (optional, not installed by default) | MIT | Optional Postgres driver loaded dynamically when `QUERY_DESK_DB_DIALECT=postgres` |
| `mysql2` (optional, not installed by default) | MIT | Optional MySQL driver loaded dynamically when `QUERY_DESK_DB_DIALECT=mysql` |

## Development and Test Dependencies

All direct and transitive packages recorded in `package-lock.json` are permissive open-source licenses (MIT or Apache-2.0), with zero GPL or AGPL packages:

| Package | Version | Scope | License | Purpose |
|---|---|---|---|---|
| `typescript` | `5.9.3` | devDependency (direct) | Apache-2.0 | TypeScript compiler for server, core modules, tests, and browser UI bundle |
| `@types/node` | `24.19.5` | devDependency (direct) | MIT | TypeScript type definitions for Node.js 24 built-in APIs |
| `undici-types` | `7.24.6` | devDependency (transitive via `@types/node`) | MIT | Type definitions for standard Fetch API types in Node.js |
| `playwright-core` | `1.66.1` | devDependency (direct) | Apache-2.0 | Headless Chrome automation for local E2E verification (drives locally installed Chrome) |
