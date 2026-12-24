import type {
  DbDialect,
  PrincipalContext,
  RoleName,
  SchemaCatalog,
  TableSchema,
} from '../types.js';
import { getTableOrThrow, quoteDialectIdentifier } from '../db/adapter.js';

export class PolicyError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode = 403, code = 'POLICY_DENIED') {
    super(message);
    this.name = 'PolicyError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface RoleDefinition {
  role: RoleName;
  label: string;
  description: string;
  deniedColumns: Record<string, string[]>;
  proposeTables: string[] | '*';
  canApprove: boolean;
  requiresRegion: boolean;
  approvalReadScope: 'all' | 'region' | 'analyst_tickets' | 'redacted_summary';
  auditReadScope: 'all' | 'own' | 'none';
}

export const ROLE_DEFINITIONS: Record<RoleName, RoleDefinition> = {
  executive: {
    role: 'executive',
    label: 'Executive Viewer',
    description: 'Read-only access to all business tables and BI dashboards; no mutation proposals or approvals.',
    deniedColumns: {},
    proposeTables: [],
    canApprove: false,
    requiresRegion: false,
    approvalReadScope: 'redacted_summary',
    auditReadScope: 'none',
  },
  analyst: {
    role: 'analyst',
    label: 'Data Analyst',
    description: 'Read access with tenant PII columns restricted; may propose maintenance_tickets mutations only.',
    deniedColumns: {
      tenants: ['contact_email', 'phone'],
    },
    proposeTables: ['maintenance_tickets'],
    canApprove: false,
    requiresRegion: false,
    approvalReadScope: 'analyst_tickets',
    auditReadScope: 'own',
  },
  regional_manager: {
    role: 'regional_manager',
    label: 'Regional Manager',
    description: 'Row-level scoped access to assigned region across direct and linked child tables; may propose maintenance_tickets and units mutations in own region.',
    deniedColumns: {},
    proposeTables: ['maintenance_tickets', 'units'],
    canApprove: false,
    requiresRegion: true,
    approvalReadScope: 'region',
    auditReadScope: 'own',
  },
  admin: {
    role: 'admin',
    label: 'Workspace Admin',
    description: 'Full read visibility, audit access, and human approval authority for queued mutations; direct unapproved writes remain disabled.',
    deniedColumns: {},
    proposeTables: '*',
    canApprove: true,
    requiresRegion: false,
    approvalReadScope: 'all',
    auditReadScope: 'all',
  },
};

const VALID_ROLES = new Set<string>(Object.keys(ROLE_DEFINITIONS));

// Explicit preferred FK edges to ensure deterministic RLS routing on multi-path schemas (e.g., leases via units -> properties)
const PREFERRED_RLS_FK: Record<string, string> = {
  leases: 'unit_id',
  maintenance_tickets: 'property_id',
  rent_invoices: 'lease_id',
  units: 'property_id',
};

export function validatePrincipal(rawRole?: string | null, rawRegion?: string | number | null): PrincipalContext {
  const roleStr = rawRole === undefined || rawRole === null || String(rawRole).trim() === ''
    ? 'executive'
    : String(rawRole).trim();

  if (!VALID_ROLES.has(roleStr)) {
    throw new PolicyError(`Invalid role "${roleStr}". Allowed roles: executive, analyst, regional_manager, admin.`, 400, 'INVALID_ROLE');
  }

  const role = roleStr as RoleName;
  const def = ROLE_DEFINITIONS[role];

  let regionId: number | undefined;
  if (rawRegion !== undefined && rawRegion !== null && String(rawRegion).trim() !== '') {
    const parsed = Number(rawRegion);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      throw new PolicyError(`Invalid region_id "${String(rawRegion)}". Must be a positive integer.`, 400, 'INVALID_REGION');
    }
    regionId = parsed;
  }

  if (def.requiresRegion && regionId === undefined) {
    throw new PolicyError('Role "regional_manager" requires a valid positive integer region_id.', 400, 'REGION_REQUIRED');
  }

  return {
    role,
    regionId: def.requiresRegion || role === 'analyst' ? regionId : undefined,
  };
}

export function getDeniedColumns(tableName: string, principal: PrincipalContext): string[] {
  const def = ROLE_DEFINITIONS[principal.role];
  return def.deniedColumns[tableName] ? [...def.deniedColumns[tableName]] : [];
}

export function getAllowedColumns(table: TableSchema, principal: PrincipalContext): string[] {
  const denied = new Set(getDeniedColumns(table.name, principal));
  return table.columns.map((c) => c.name).filter((name) => !denied.has(name));
}

export function assertColumnReadable(
  table: TableSchema,
  columnName: string,
  principal: PrincipalContext
): void {
  const exists = table.columns.some((c) => c.name === columnName);
  if (!exists) {
    throw new PolicyError(`Column "${table.name}.${columnName}" does not exist in introspected schema.`, 400, 'UNKNOWN_COLUMN');
  }
  const denied = new Set(getDeniedColumns(table.name, principal));
  if (denied.has(columnName)) {
    throw new PolicyError(
      `Role "${principal.role}" is denied access to restricted column "${table.name}.${columnName}".`,
      403,
      'COLUMN_DENIED'
    );
  }
}

export function assertCanProposeMutation(tableName: string, principal: PrincipalContext): void {
  const def = ROLE_DEFINITIONS[principal.role];
  if (def.proposeTables === '*') {
    return;
  }
  if (!def.proposeTables.includes(tableName)) {
    throw new PolicyError(
      `Role "${principal.role}" is not permitted to propose mutations on table "${tableName}".`,
      403,
      'MUTATION_PROPOSAL_DENIED'
    );
  }
}

export function assertCanApproveMutation(principal: PrincipalContext): void {
  const def = ROLE_DEFINITIONS[principal.role];
  if (!def.canApprove) {
    throw new PolicyError(
      `Role "${principal.role}" does not have human approval authority. Admin role required.`,
      403,
      'APPROVAL_AUTHORITY_DENIED'
    );
  }
}

export function describePrincipalScope(principal: PrincipalContext): string {
  const def = ROLE_DEFINITIONS[principal.role];
  if (principal.regionId !== undefined) {
    return `${def.label} (RLS scoped to region_id = ${principal.regionId})`;
  }
  if (principal.role === 'analyst') {
    return `${def.label} (tenants.contact_email and tenants.phone restricted)`;
  }
  return `${def.label} (all regions, read-only default)`;
}

export interface RlsCompilation {
  clause: string | null;
  params: unknown[];
  description: string | null;
}

export interface FkHop {
  fromTable: string;
  fromColumn: string;
  toTable: string;
  toColumn: string;
}

export function findRlsPath(
  tableName: string,
  catalog: SchemaCatalog,
  visited = new Set<string>()
): { kind: 'direct'; column: string } | { kind: 'hops'; hops: FkHop[]; anchorColumn: string } | null {
  if (visited.has(tableName)) {
    return null;
  }
  const table = catalog.tables.find((t) => t.name === tableName);
  if (!table) {
    return null;
  }

  if (table.name === 'regions' && table.columns.some((c) => c.name === 'id')) {
    return { kind: 'direct', column: 'id' };
  }
  if (table.columns.some((c) => c.name === 'region_id')) {
    return { kind: 'direct', column: 'region_id' };
  }

  const nextVisited = new Set(visited);
  nextVisited.add(tableName);

  // Deterministic ordering: explicit preferred FK first, then NOT NULL FKs, then remaining FKs sorted by column name
  const preferredCol = PREFERRED_RLS_FK[tableName];
  const orderedFks = [...table.foreignKeys].sort((a, b) => {
    if (preferredCol) {
      if (a.column === preferredCol && b.column !== preferredCol) return -1;
      if (b.column === preferredCol && a.column !== preferredCol) return 1;
    }
    const colA = table.columns.find((c) => c.name === a.column);
    const colB = table.columns.find((c) => c.name === b.column);
    const notNullA = colA && !colA.nullable ? 0 : 1;
    const notNullB = colB && !colB.nullable ? 0 : 1;
    if (notNullA !== notNullB) return notNullA - notNullB;
    return a.column.localeCompare(b.column);
  });

  for (const fk of orderedFks) {
    const sub = findRlsPath(fk.referencedTable, catalog, nextVisited);
    if (!sub) continue;
    const hop: FkHop = {
      fromTable: tableName,
      fromColumn: fk.column,
      toTable: fk.referencedTable,
      toColumn: fk.referencedColumn,
    };
    if (sub.kind === 'direct') {
      return { kind: 'hops', hops: [hop], anchorColumn: sub.column };
    }
    return { kind: 'hops', hops: [hop, ...sub.hops], anchorColumn: sub.anchorColumn };
  }

  return null;
}

export function compileRlsPredicate(
  table: TableSchema,
  principal: PrincipalContext,
  catalog: SchemaCatalog,
  dialect: DbDialect,
  tableRef?: string,
  useMainPrefix = false
): RlsCompilation {
  if (principal.regionId === undefined) {
    return { clause: null, params: [], description: null };
  }

  const q = (ident: string) => quoteDialectIdentifier(dialect, ident);
  const qualifier = tableRef ? q(tableRef) : q(table.name);
  const tablePrefix = useMainPrefix && dialect === 'sqlite' ? 'main.' : '';

  const path = findRlsPath(table.name, catalog);
  if (!path) {
    throw new PolicyError(
      `Fail-closed RLS: table "${table.name}" has no reachable foreign-key path to region_id for scoped role "${principal.role}".`,
      403,
      'RLS_UNREACHABLE_TABLE'
    );
  }

  if (path.kind === 'direct') {
    return {
      clause: `${qualifier}.${q(path.column)} = ?`,
      params: [principal.regionId],
      description: `${table.name}.${path.column} = ${principal.regionId}`,
    };
  }

  // Build nested EXISTS subquery chain from outermost hop to innermost anchor
  const buildChain = (index: number, outerAlias: string): string => {
    const hop = path.hops[index];
    const alias = `_rls_${index + 1}`;
    const joinCond = `${alias}.${q(hop.toColumn)} = ${outerAlias}.${q(hop.fromColumn)}`;
    if (index === path.hops.length - 1) {
      return `EXISTS (SELECT 1 FROM ${tablePrefix}${q(hop.toTable)} ${alias} WHERE ${joinCond} AND ${alias}.${q(path.anchorColumn)} = ?)`;
    }
    const inner = buildChain(index + 1, alias);
    return `EXISTS (SELECT 1 FROM ${tablePrefix}${q(hop.toTable)} ${alias} WHERE ${joinCond} AND ${inner})`;
  };

  const hopSummary = path.hops.map((h) => `${h.fromTable}.${h.fromColumn} to ${h.toTable}.${h.toColumn}`).join(', ');
  return {
    clause: buildChain(0, qualifier),
    params: [principal.regionId],
    description: `${table.name} scoped via (${hopSummary}) where ${path.anchorColumn} = ${principal.regionId}`,
  };
}

export interface ShadowCteResult {
  cteSql: string;
  cteParams: unknown[];
  policyFilters: string[];
}

export function buildScopedShadowCtes(
  tableNames: string[],
  principal: PrincipalContext,
  catalog: SchemaCatalog,
  dialect: DbDialect
): ShadowCteResult {
  const uniqueTables = Array.from(new Set(tableNames));
  const q = (ident: string) => quoteDialectIdentifier(dialect, ident);
  const cteParts: string[] = [];
  const cteParams: unknown[] = [];
  const policyFilters: string[] = [];

  for (const name of uniqueTables) {
    const table = getTableOrThrow(catalog, name);
    const allowedCols = getAllowedColumns(table, principal);
    if (allowedCols.length === 0) {
      throw new PolicyError(
        `Role "${principal.role}" has no readable columns on table "${table.name}".`,
        403,
        'TABLE_DENIED'
      );
    }
    const colList = allowedCols.map((c) => q(c)).join(', ');
    const sourceRef = dialect === 'sqlite' ? `main.${q(table.name)}` : q(table.name);
    const rls = compileRlsPredicate(table, principal, catalog, dialect, '_src', true);
    const whereSql = rls.clause ? ` WHERE ${rls.clause}` : '';
    if (rls.description) {
      policyFilters.push(rls.description);
    }
    const denied = getDeniedColumns(table.name, principal);
    if (denied.length > 0) {
      policyFilters.push(`excluded restricted columns on ${table.name}: ${denied.join(', ')}`);
    }
    cteParts.push(`${q(table.name)} AS (SELECT ${colList} FROM ${sourceRef} AS _src${whereSql})`);
    cteParams.push(...rls.params);
  }

  return {
    cteSql: cteParts.length > 0 ? `WITH ${cteParts.join(', ')} ` : '',
    cteParams,
    policyFilters,
  };
}

export function getRolePolicyMatrix(): Array<{
  role: RoleName;
  label: string;
  description: string;
  deniedColumns: Record<string, string[]>;
  proposeTables: string[] | '*';
  canApprove: boolean;
  requiresRegion: boolean;
  approvalReadScope: string;
  auditReadScope: string;
}> {
  return Object.values(ROLE_DEFINITIONS);
}
