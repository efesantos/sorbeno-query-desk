export type DbDialect = 'sqlite' | 'postgres' | 'mysql';

export type RoleName = 'executive' | 'analyst' | 'regional_manager' | 'admin';

export interface PrincipalContext {
  role: RoleName;
  regionId?: number;
  actorId?: string;
}

export interface ColumnSchema {
  name: string;
  type: string;
  nullable: boolean;
  isPrimaryKey: boolean;
  defaultValue: string | null;
}

export interface ForeignKeySchema {
  column: string;
  referencedTable: string;
  referencedColumn: string;
}

export interface RelationshipSchema {
  fromTable: string;
  fromColumn: string;
  toTable: string;
  toColumn: string;
}

export interface TableSchema {
  name: string;
  columns: ColumnSchema[];
  primaryKeys: string[];
  foreignKeys: ForeignKeySchema[];
  rowCount: number;
}

export interface SchemaCatalog {
  dialect: DbDialect;
  databaseLabel: string;
  introspectedAt: string;
  tables: TableSchema[];
  relationships: RelationshipSchema[];
}

export type FilterOperator = 'eq' | 'neq' | 'gt' | 'gte' | 'lt' | 'lte' | 'like' | 'in';

export interface QueryFilter {
  column: string;
  op: FilterOperator;
  value: string | number | boolean | null | Array<string | number>;
}

export interface QueryOrderBy {
  column: string;
  direction: 'asc' | 'desc';
}

export interface TableQueryInput {
  table: string;
  columns?: string[];
  filters?: QueryFilter[];
  orderBy?: QueryOrderBy[];
  limit?: number;
  offset?: number;
}

export type AggregateFn = 'count' | 'sum' | 'avg' | 'min' | 'max';

export interface AggregateMetric {
  fn: AggregateFn;
  column?: string;
  alias?: string;
}

export interface AggregateQueryInput {
  table: string;
  groupBy?: string[];
  metrics: AggregateMetric[];
  filters?: QueryFilter[];
  limit?: number;
}

export type MutationOperation = 'insert' | 'update' | 'delete';

export interface MutationProposalInput {
  table: string;
  operation: MutationOperation;
  values?: Record<string, string | number | boolean | null>;
  where?: Record<string, string | number | boolean | null>;
  reason: string;
}

export type ApprovalStatus =
  | 'pending'
  | 'approved'
  | 'executing'
  | 'executed'
  | 'rejected'
  | 'failed';

export interface ApprovalPreview {
  expectedAffectedRows: number;
  sampleRows: Array<Record<string, unknown>>;
  proposedValues?: Record<string, string | number | boolean | null>;
}

export interface ApprovalRecord {
  id: string;
  status: ApprovalStatus;
  dialect: DbDialect;
  databaseIdentity: string;
  requestedByRole: RoleName;
  requestedByRegionId: number | null;
  targetTable: string;
  targetRegionId: number | null;
  operation: MutationOperation;
  sqlStatement: string;
  params: unknown[];
  expectedAffectedRows: number;
  statementHash: string;
  preview: ApprovalPreview;
  reason: string;
  createdAt: string;
  reviewedBy: string | null;
  reviewedAt: string | null;
  decisionReason: string | null;
  executedAt: string | null;
  executionResult: {
    rowsAffected: number;
    error?: string;
  } | null;
}

export interface RedactedApprovalSummary {
  total: number;
  pending: number;
  approved: number;
  executed: number;
  rejected: number;
  failed: number;
  redacted: true;
  note: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  role: RoleName;
  regionId: number | null;
  action: string;
  target: string;
  outcome: 'allowed' | 'denied' | 'error';
  detail: string;
}

export interface QueryResult {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  durationMs: number;
  truncated: boolean;
}

export interface WriteResult {
  rowsAffected: number;
  lastInsertRowid?: number | string;
}

export interface KpiCard {
  id: string;
  label: string;
  value: number;
  formattedValue: string;
  unit: 'count' | 'currency_eur' | 'sqm' | 'percent';
  sourceTable: string;
  sourceColumn?: string;
}

export interface TimeSeriesPoint {
  period: string;
  value: number;
  count: number;
}

export interface TimeSeriesChart {
  id: string;
  title: string;
  subtitle: string;
  table: string;
  dateColumn: string;
  metricColumn: string | null;
  metricLabel: string;
  unit: 'count' | 'currency_eur';
  points: TimeSeriesPoint[];
}

export interface CategorySlice {
  label: string;
  value: number;
  count: number;
}

export interface CategoryChart {
  id: string;
  title: string;
  subtitle: string;
  table: string;
  categoryColumn: string;
  metricColumn: string | null;
  metricLabel: string;
  unit: 'count' | 'currency_eur';
  slices: CategorySlice[];
}

export interface DashboardModel {
  generatedAt: string;
  databaseLabel: string;
  dialect: DbDialect;
  principal: PrincipalContext;
  scopeDescription: string;
  disclaimer: string;
  kpis: KpiCard[];
  timeSeries: TimeSeriesChart[];
  categoryBreakdowns: CategoryChart[];
  entityCoverage: Array<{
    table: string;
    visibleRowCount: number;
    columnCount: number;
    restrictedColumns: string[];
  }>;
  /** Tables withheld because the role's row-level scope cannot be applied to them. */
  hiddenTables: string[];
}

export interface AnalystCitation {
  tables: string[];
  columns: string[];
  relationships: string[];
  policyFilters: string[];
  notes: string[];
}

export interface AnalystPreviewResult {
  mode: 'natural_language' | 'custom_sql';
  question: string;
  sql: string;
  params: unknown[];
  explainPlan: string[];
  guardrails: {
    readOnly: true;
    rowLimit: number;
    maxRowLimit: number;
    timeoutMs: number;
    shadowCteProtected: boolean;
  };
  citations: AnalystCitation;
  engine: 'local_deterministic' | 'custom_sql' | 'byok';
}

export interface AnalystExecutionResult extends AnalystPreviewResult {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  rowCount: number;
  durationMs: number;
  truncated: boolean;
}

export interface ByokConfig {
  enabled: boolean;
  endpoint: string | null;
  apiKey: string | null;
  timeoutMs: number;
  maxResponseBytes: number;
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}
