type RoleName = 'executive' | 'analyst' | 'regional_manager' | 'admin';

interface WorkspaceResponse {
  dialect: string;
  databaseLabel: string;
  principal: { role: RoleName; regionId?: number };
  scopeDescription: string;
  disclaimer: string;
  byok: { enabled: boolean; configured: boolean };
  roles: Array<{
    role: RoleName;
    label: string;
    description: string;
    deniedColumns: Record<string, string[]>;
    proposeTables: string[] | '*';
    canApprove: boolean;
    requiresRegion: boolean;
    approvalReadScope: string;
    auditReadScope: string;
  }>;
  roleSwitchEnabled: boolean;
}

interface DashboardResponse {
  scopeDescription: string;
  disclaimer: string;
  kpis: Array<{
    id: string;
    label: string;
    value: number;
    formattedValue: string;
    sourceTable: string;
    sourceColumn?: string;
  }>;
  timeSeries: Array<{
    id: string;
    title: string;
    subtitle: string;
    unit: 'count' | 'currency_eur';
    points: Array<{ period: string; value: number; count: number }>;
  }>;
  categoryBreakdowns: Array<{
    id: string;
    title: string;
    subtitle: string;
    unit: 'count' | 'currency_eur';
    slices: Array<{ label: string; value: number; count: number }>;
  }>;
  entityCoverage: Array<{
    table: string;
    visibleRowCount: number;
    columnCount: number;
    restrictedColumns: string[];
  }>;
  hiddenTables: string[];
}

interface SchemaResponse {
  dialect: string;
  databaseLabel: string;
  tables: Array<{
    name: string;
    primaryKeys: string[];
    foreignKeys: Array<{ column: string; referencedTable: string; referencedColumn: string }>;
    columns: Array<{ name: string; type: string; isPrimaryKey: boolean }>;
    restrictedColumns: string[];
    rowCount: number;
  }>;
  relationships: Array<{ fromTable: string; fromColumn: string; toTable: string; toColumn: string }>;
}

interface AnalystPreview {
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
  citations: {
    tables: string[];
    columns: string[];
    relationships: string[];
    policyFilters: string[];
    notes: string[];
  };
  engine: string;
}

interface AnalystExec extends AnalystPreview {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  rowCount: number;
  durationMs: number;
  truncated: boolean;
}

interface ApprovalItem {
  id: string;
  status: string;
  requestedByRole: string;
  requestedByRegionId: number | null;
  targetTable: string;
  targetRegionId: number | null;
  operation: string;
  sqlStatement: string;
  params: unknown[];
  expectedAffectedRows: number;
  statementHash: string;
  preview: {
    expectedAffectedRows: number;
    sampleRows: Array<Record<string, unknown>>;
    proposedValues?: Record<string, unknown>;
  };
  reason: string;
  createdAt: string;
  reviewedBy: string | null;
  reviewedAt: string | null;
  decisionReason: string | null;
  executedAt: string | null;
  executionResult: { rowsAffected: number; error?: string } | null;
}

interface AuditEvent {
  id: string;
  timestamp: string;
  role: string;
  regionId: number | null;
  action: string;
  target: string;
  outcome: 'allowed' | 'denied' | 'error';
  detail: string;
}

const SVG_NS = 'http://www.w3.org/2000/svg';

const state = {
  activeTab: 'bi',
  role: 'executive' as RoleName,
  regionId: '1',
  analystMode: 'natural_language' as 'natural_language' | 'custom_sql',
  analystPreview: null as AnalystPreview | null,
  auditFilter: 'all' as 'all' | 'allowed' | 'denied',
  auditEvents: [] as AuditEvent[],
  tables: [] as string[],
  refreshSeq: 0,
  roleSwitchEnabled: false,
};

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

function clearEl(el: HTMLElement): void {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | number> = {},
  text?: string
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== undefined) node.textContent = text;
  return node;
}

function buildHeaders(includeJson = false): Record<string, string> {
  const headers: Record<string, string> = {};
  if (state.roleSwitchEnabled) {
    headers['X-Query-Desk-Role'] = state.role;
    if (state.role === 'regional_manager') {
      headers['X-Query-Desk-Region'] = state.regionId;
    }
  }
  if (includeJson) {
    headers['Content-Type'] = 'application/json';
  }
  return headers;
}

interface ApiResult<T> {
  ok: boolean;
  /** The role or region changed while this request was in flight, so its data must not be shown. */
  stale: boolean;
  data: T;
}

function activeScope(): string {
  return `${state.role}:${state.regionId}`;
}

function showLoadError(message: string | null): void {
  const banner = byId<HTMLDivElement>('global-status');
  banner.textContent = message ?? '';
  banner.classList.toggle('hidden', message === null);
}

async function apiFetch<T>(path: string, method = 'GET', body?: unknown): Promise<ApiResult<T>> {
  const scope = activeScope();
  const init: RequestInit = {
    method,
    headers: buildHeaders(body !== undefined),
  };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  const data = (await res.json()) as T;
  return { ok: res.ok, stale: scope !== activeScope(), data };
}

function formatCompact(val: number, unit: 'count' | 'currency_eur'): string {
  const rounded = Math.round(val);
  if (unit === 'currency_eur') {
    if (Math.abs(rounded) >= 1_000_000) {
      return `EUR ${(rounded / 1_000_000).toFixed(1)}M`;
    }
    if (Math.abs(rounded) >= 1_000) {
      return `EUR ${(rounded / 1_000).toFixed(1)}k`;
    }
    return `EUR ${rounded}`;
  }
  return rounded.toLocaleString('en-US');
}

function updateRegionVisibility(): void {
  const group = byId<HTMLDivElement>('region-group');
  if (state.role === 'regional_manager') {
    group.classList.remove('hidden');
  } else {
    group.classList.add('hidden');
  }
}

async function loadWorkspace(): Promise<void> {
  const res = await apiFetch<WorkspaceResponse>('/api/workspace');
  if (!res.ok || res.stale) return;
  const ws = res.data;
  state.roleSwitchEnabled = ws.roleSwitchEnabled;
  const roleSelect = byId<HTMLSelectElement>('role-select');
  roleSelect.disabled = !ws.roleSwitchEnabled;
  roleSelect.title = ws.roleSwitchEnabled ? '' : 'Role switching is disabled by server configuration.';

  const meta = byId<HTMLDivElement>('connection-meta');
  clearEl(meta);
  meta.appendChild(el('span', 'badge badge-neutral', `Dialect: ${ws.dialect.toUpperCase()}`));
  meta.appendChild(el('span', 'badge badge-neutral', `Database: ${ws.databaseLabel}`));
  meta.appendChild(el('span', 'badge badge-ok', 'Read-Only Default'));

  byId<HTMLSpanElement>('active-scope-badge').textContent = ws.scopeDescription;
  byId<HTMLSpanElement>('byok-status-badge').textContent = ws.byok.enabled
    ? 'BYOK: Enabled (env-pinned)'
    : 'BYOK: Disabled by default (zero API spend)';
  byId<HTMLParagraphElement>('disclaimer-banner').textContent = ws.disclaimer;

  const matrixBody = byId<HTMLTableSectionElement>('policy-matrix-body');
  clearEl(matrixBody);
  for (const r of ws.roles) {
    const tr = el('tr');
    tr.appendChild(el('td', undefined, `${r.label} (${r.role})`));
    const deniedEntries = Object.entries(r.deniedColumns);
    const colScope = r.requiresRegion
      ? 'Row-level scoped to assigned region_id across FK chains'
      : deniedEntries.length > 0
      ? `Restricted: ${deniedEntries.map(([t, cols]) => `${t}(${cols.join(', ')})`).join('; ')}`
      : 'All introspected tables and columns';
    tr.appendChild(el('td', undefined, colScope));
    const propScope =
      r.proposeTables === '*'
        ? 'All tables (queued for approval)'
        : r.proposeTables.length > 0
        ? r.proposeTables.join(', ')
        : 'None (read-only)';
    tr.appendChild(el('td', undefined, propScope));
    tr.appendChild(el('td', undefined, r.canApprove ? 'Yes (Web UI Approval Queue)' : 'No'));
    tr.appendChild(el('td', undefined, r.auditReadScope));
    matrixBody.appendChild(tr);
  }
}

async function loadDashboard(): Promise<void> {
  const res = await apiFetch<DashboardResponse & { error?: string }>('/api/dashboard');
  if (res.stale) return;
  const data = res.data;

  const kpiGrid = byId<HTMLDivElement>('bi-kpi-grid');
  clearEl(kpiGrid);
  if (!res.ok) {
    // Never leave another role's figures on screen
    clearEl(byId<HTMLDivElement>('bi-chart-grid'));
    clearEl(byId<HTMLTableSectionElement>('bi-coverage-body'));
    showLoadError(`Dashboard unavailable: ${data.error ?? 'request failed'}`);
    return;
  }
  showLoadError(
    data.hiddenTables.length > 0
      ? `Hidden for this role because row-level scope cannot be applied: ${data.hiddenTables.join(', ')}`
      : null
  );
  data.kpis.forEach((kpi, idx) => {
    const card = el('div', idx < 2 ? 'kpi-card kpi-featured' : 'kpi-card');
    card.appendChild(el('span', 'kpi-label', kpi.label));
    card.appendChild(el('span', 'kpi-value', kpi.formattedValue));
    card.appendChild(
      el('span', 'kpi-source', kpi.sourceColumn ? `${kpi.sourceTable}.${kpi.sourceColumn}` : kpi.sourceTable)
    );
    kpiGrid.appendChild(card);
  });

  const chartGrid = byId<HTMLDivElement>('bi-chart-grid');
  clearEl(chartGrid);

  for (const ts of data.timeSeries) {
    const card = el('article', 'card');
    const hdr = el('div', 'card-header');
    const titleWrap = el('div');
    titleWrap.appendChild(el('h3', undefined, ts.title));
    titleWrap.appendChild(el('p', 'muted small', ts.subtitle));
    hdr.appendChild(titleWrap);
    card.appendChild(hdr);
    card.appendChild(renderTimeSeriesSvg(ts));

    const legend = el('div', 'chart-legend');
    for (const pt of ts.points) {
      const item = el('div', 'legend-item');
      item.appendChild(el('span', undefined, pt.period));
      item.appendChild(el('strong', undefined, formatCompact(pt.value, ts.unit)));
      legend.appendChild(item);
    }
    card.appendChild(legend);
    chartGrid.appendChild(card);
  }

  for (const cat of data.categoryBreakdowns) {
    const card = el('article', 'card');
    const hdr = el('div', 'card-header');
    const titleWrap = el('div');
    titleWrap.appendChild(el('h3', undefined, cat.title));
    titleWrap.appendChild(el('p', 'muted small', cat.subtitle));
    hdr.appendChild(titleWrap);
    card.appendChild(hdr);
    card.appendChild(renderCategorySvg(cat));

    const legend = el('div', 'chart-legend');
    for (const sl of cat.slices) {
      const item = el('div', 'legend-item');
      item.appendChild(el('span', undefined, sl.label));
      item.appendChild(el('strong', undefined, formatCompact(sl.value, cat.unit)));
      legend.appendChild(item);
    }
    card.appendChild(legend);
    chartGrid.appendChild(card);
  }

  const covBody = byId<HTMLTableSectionElement>('bi-coverage-body');
  clearEl(covBody);
  for (const row of data.entityCoverage) {
    const tr = el('tr');
    tr.appendChild(el('td', undefined, row.table));
    tr.appendChild(el('td', undefined, String(row.visibleRowCount)));
    tr.appendChild(el('td', undefined, String(row.columnCount)));
    tr.appendChild(
      el('td', undefined, row.restrictedColumns.length > 0 ? row.restrictedColumns.join(', ') : 'None')
    );
    covBody.appendChild(tr);
  }
}

function renderTimeSeriesSvg(chart: DashboardResponse['timeSeries'][number]): SVGSVGElement {
  const width = 520;
  const height = 210;
  const padL = 16;
  const padR = 16;
  const padT = 26;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxVal = Math.max(1, ...chart.points.map((p) => p.value));

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'chart-svg',
    role: 'img',
    'aria-label': `${chart.title}: ${chart.points.map((p) => `${p.period} ${formatCompact(p.value, chart.unit)}`).join(', ')}`,
  });
  svg.appendChild(svgEl('title', {}, chart.title));

  svg.appendChild(
    svgEl('line', {
      x1: padL,
      y1: padT + plotH,
      x2: width - padR,
      y2: padT + plotH,
      stroke: '#b9c6cd',
      'stroke-width': 1,
    })
  );

  const count = Math.max(1, chart.points.length);
  const gap = 10;
  const barW = Math.max(14, (plotW - gap * (count - 1)) / count);

  chart.points.forEach((pt, idx) => {
    const x = padL + idx * (barW + gap);
    const barH = Math.max(4, (pt.value / maxVal) * plotH);
    const y = padT + plotH - barH;

    svg.appendChild(
      svgEl('rect', {
        x,
        y,
        width: barW,
        height: barH,
        rx: 4,
        fill: '#0f766e',
      })
    );

    svg.appendChild(
      svgEl(
        'text',
        {
          x: x + barW / 2,
          y: y - 6,
          'text-anchor': 'middle',
          'font-size': 10,
          fill: '#111921',
          'font-weight': '600',
        },
        formatCompact(pt.value, chart.unit)
      )
    );

    svg.appendChild(
      svgEl(
        'text',
        {
          x: x + barW / 2,
          y: height - 12,
          'text-anchor': 'middle',
          'font-size': 10,
          fill: '#5a6977',
        },
        pt.period.slice(-5)
      )
    );
  });

  return svg;
}

function renderCategorySvg(chart: DashboardResponse['categoryBreakdowns'][number]): SVGSVGElement {
  const width = 520;
  const rowH = 32;
  const padT = 10;
  const height = Math.max(110, padT * 2 + chart.slices.length * rowH);
  const labelW = 128;
  const valW = 86;
  const barMaxW = width - labelW - valW - 18;
  const maxVal = Math.max(1, ...chart.slices.map((s) => s.value));

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'chart-svg',
    role: 'img',
    'aria-label': `${chart.title}: ${chart.slices.map((s) => `${s.label} ${formatCompact(s.value, chart.unit)}`).join(', ')}`,
  });
  svg.appendChild(svgEl('title', {}, chart.title));

  chart.slices.forEach((sl, idx) => {
    const y = padT + idx * rowH;
    const barW = Math.max(4, (sl.value / maxVal) * barMaxW);
    const labelText = sl.label.length > 16 ? `${sl.label.slice(0, 15)}...` : sl.label;

    svg.appendChild(
      svgEl(
        'text',
        {
          x: 4,
          y: y + 17,
          'font-size': 11,
          fill: '#111921',
          'font-weight': '600',
        },
        labelText
      )
    );

    svg.appendChild(
      svgEl('rect', {
        x: labelW,
        y: y + 5,
        width: barMaxW,
        height: 16,
        rx: 4,
        fill: '#eef2f3',
      })
    );

    svg.appendChild(
      svgEl('rect', {
        x: labelW,
        y: y + 5,
        width: barW,
        height: 16,
        rx: 4,
        fill: idx === 0 ? '#0f766e' : '#3b827a',
      })
    );

    svg.appendChild(
      svgEl(
        'text',
        {
          x: width - 4,
          y: y + 17,
          'text-anchor': 'end',
          'font-size': 11,
          fill: '#3f4c58',
          'font-weight': '600',
        },
        formatCompact(sl.value, chart.unit)
      )
    );
  });

  return svg;
}

async function loadSchema(): Promise<void> {
  const res = await apiFetch<SchemaResponse & { error?: string }>('/api/schema');
  if (res.stale) return;
  if (!res.ok) {
    clearEl(byId<HTMLDivElement>('schema-tables-list'));
    showLoadError(`Schema unavailable: ${res.data.error ?? 'request failed'}`);
    return;
  }
  const schema = res.data;
  state.tables = schema.tables.map((t) => t.name);

  byId<HTMLSpanElement>('schema-rel-summary').textContent =
    `${schema.tables.length} tables, ${schema.relationships.length} foreign-key links`;

  const tableSelect = byId<HTMLSelectElement>('mcp-table-select');
  const prevVal = tableSelect.value;
  clearEl(tableSelect);
  for (const t of schema.tables) {
    const opt = el('option', undefined, t.name);
    opt.value = t.name;
    tableSelect.appendChild(opt);
  }
  if (prevVal && state.tables.includes(prevVal)) {
    tableSelect.value = prevVal;
  }

  const list = byId<HTMLDivElement>('schema-tables-list');
  clearEl(list);
  for (const t of schema.tables) {
    const card = el('div', 'schema-table-card');
    const head = el('div', 'schema-table-head');
    head.appendChild(el('strong', undefined, t.name));
    const fkSummary =
      t.foreignKeys.length > 0
        ? `FK: ${t.foreignKeys.map((fk) => `${fk.column} to ${fk.referencedTable}`).join(', ')}`
        : 'Root entity';
    head.appendChild(el('span', 'muted small', fkSummary));
    card.appendChild(head);

    const tags = el('div', 'col-tag-list');
    for (const c of t.columns) {
      tags.appendChild(
        el('span', c.isPrimaryKey ? 'col-tag col-pk' : 'col-tag', `${c.name}: ${c.type}`)
      );
    }
    for (const denied of t.restrictedColumns) {
      tags.appendChild(el('span', 'col-tag col-denied', `${denied}: RESTRICTED`));
    }
    card.appendChild(tags);
    list.appendChild(card);
  }

  if (!byId<HTMLTextAreaElement>('mcp-args-input').value.trim()) {
    applyMcpPreset('read');
  }
}

function applyMcpPreset(kind: 'read' | 'denied' | 'propose' | 'tools'): void {
  const toolSel = byId<HTMLSelectElement>('mcp-tool-select');
  const tableSel = byId<HTMLSelectElement>('mcp-table-select');
  const argsBox = byId<HTMLTextAreaElement>('mcp-args-input');

  if (kind === 'tools') {
    toolSel.value = '__tools_list';
    argsBox.value = '{}';
    return;
  }
  if (kind === 'read') {
    toolSel.value = 'query_table';
    if (state.tables.includes('properties')) tableSel.value = 'properties';
    argsBox.value = JSON.stringify(
      {
        table: 'properties',
        limit: 10,
      },
      null,
      2
    );
    return;
  }
  if (kind === 'denied') {
    toolSel.value = 'query_table';
    if (state.tables.includes('tenants')) tableSel.value = 'tenants';
    argsBox.value = JSON.stringify(
      {
        table: 'tenants',
        columns: ['id', 'company_name', 'contact_email'],
        limit: 5,
      },
      null,
      2
    );
    return;
  }
  if (kind === 'propose') {
    toolSel.value = 'propose_mutation';
    if (state.tables.includes('maintenance_tickets')) tableSel.value = 'maintenance_tickets';
    argsBox.value = JSON.stringify(
      {
        table: 'maintenance_tickets',
        operation: 'update',
        where: { id: 1 },
        values: { status: 'resolved' },
        reason: 'Technician confirmed HVAC coil repair completed',
      },
      null,
      2
    );
  }
}

async function runMcpInvocation(ev: Event): Promise<void> {
  ev.preventDefault();
  const toolVal = byId<HTMLSelectElement>('mcp-tool-select').value;
  const rawArgs = byId<HTMLTextAreaElement>('mcp-args-input').value.trim();
  const alertEl = byId<HTMLDivElement>('mcp-alert');
  alertEl.classList.add('hidden');

  let parsedArgs: Record<string, unknown> = {};
  if (rawArgs) {
    try {
      parsedArgs = JSON.parse(rawArgs) as Record<string, unknown>;
    } catch {
      alertEl.textContent = 'Tool Arguments must be valid JSON.';
      alertEl.className = 'inline-alert alert-error';
      return;
    }
  }

  const rpcPayload =
    toolVal === '__tools_list'
      ? { jsonrpc: '2.0', id: Date.now(), method: 'tools/list', params: {} }
      : {
          jsonrpc: '2.0',
          id: Date.now(),
          method: 'tools/call',
          params: {
            name: toolVal,
            arguments: parsedArgs,
          },
        };

  byId<HTMLPreElement>('mcp-request-view').textContent = JSON.stringify(rpcPayload, null, 2);
  const res = await apiFetch<Record<string, unknown>>('/mcp', 'POST', rpcPayload);
  if (res.stale) return;
  byId<HTMLPreElement>('mcp-response-view').textContent = JSON.stringify(res.data, null, 2);

  const resultObj = res.data.result as { isError?: boolean; structuredContent?: { error?: string } } | undefined;
  const rpcError = res.data.error as { message?: string } | undefined;

  if (!res.ok || rpcError || resultObj?.isError) {
    const errText =
      rpcError?.message ??
      resultObj?.structuredContent?.error ??
      String((res.data as { error?: string }).error ?? 'MCP request denied.');
    alertEl.textContent = `Denied or blocked: ${errText}`;
    alertEl.className = 'inline-alert alert-error';
  } else {
    alertEl.textContent = `MCP call succeeded (${toolVal}).`;
    alertEl.className = 'inline-alert alert-ok';
    if (toolVal === 'propose_mutation') {
      await loadApprovals();
    }
  }
}

function invalidateAnalystPreview(showStaleNotice: boolean): void {
  const hadPreview = state.analystPreview !== null;
  state.analystPreview = null;
  byId<HTMLButtonElement>('analyst-execute-btn').disabled = true;
  byId<HTMLElement>('analyst-results-card').classList.add('hidden');
  byId<HTMLSpanElement>('analyst-gate-hint').textContent = 'Run Dry-Run Preview to unlock execution.';
  if (showStaleNotice && hadPreview) {
    byId<HTMLDivElement>('analyst-stale-notice').classList.remove('hidden');
  } else {
    byId<HTMLDivElement>('analyst-stale-notice').classList.add('hidden');
  }
}

function setAnalystMode(mode: 'natural_language' | 'custom_sql'): void {
  state.analystMode = mode;
  const nlBtn = byId<HTMLButtonElement>('mode-nl-btn');
  const sqlBtn = byId<HTMLButtonElement>('mode-sql-btn');
  const lbl = byId<HTMLLabelElement>('analyst-input-label');

  nlBtn.classList.toggle('active', mode === 'natural_language');
  nlBtn.setAttribute('aria-pressed', String(mode === 'natural_language'));
  sqlBtn.classList.toggle('active', mode === 'custom_sql');
  sqlBtn.setAttribute('aria-pressed', String(mode === 'custom_sql'));
  lbl.textContent =
    mode === 'natural_language'
      ? 'Natural-Language Question'
      : 'Custom Read-Only SELECT SQL (Guardrail and RLS Scoped)';
  invalidateAnalystPreview(true);
}

async function runAnalystPreview(ev: Event): Promise<void> {
  ev.preventDefault();
  const inputVal = byId<HTMLTextAreaElement>('analyst-input').value.trim();
  const errBox = byId<HTMLDivElement>('analyst-error');
  errBox.classList.add('hidden');
  byId<HTMLDivElement>('analyst-stale-notice').classList.add('hidden');
  byId<HTMLElement>('analyst-results-card').classList.add('hidden');

  const payload =
    state.analystMode === 'custom_sql'
      ? { mode: 'custom_sql', sql: inputVal }
      : { mode: 'natural_language', question: inputVal };

  const res = await apiFetch<AnalystPreview & { error?: string; code?: string }>(
    '/api/analyst/preview',
    'POST',
    payload
  );
  if (res.stale) return;

  if (!res.ok) {
    invalidateAnalystPreview(false);
    byId<HTMLElement>('analyst-preview-card').classList.add('hidden');
    byId<HTMLElement>('analyst-results-card').classList.add('hidden');
    errBox.textContent = `${res.data.code ?? 'REJECTED'}: ${res.data.error ?? 'Preview failed.'}`;
    errBox.classList.remove('hidden');
    return;
  }

  state.analystPreview = res.data;
  renderAnalystPreview(res.data);
  byId<HTMLButtonElement>('analyst-execute-btn').disabled = false;
  byId<HTMLSpanElement>('analyst-gate-hint').textContent =
    'Dry-run preview verified. Ready to execute read-only query.';
}

function renderAnalystPreview(preview: AnalystPreview): void {
  const card = byId<HTMLElement>('analyst-preview-card');
  card.classList.remove('hidden');
  byId<HTMLSpanElement>('analyst-engine-badge').textContent =
    preview.engine === 'local_deterministic'
      ? 'Local Deterministic Translator'
      : preview.engine === 'byok'
      ? 'BYOK Provider'
      : 'Custom SQL Inspector';

  const pills = byId<HTMLDivElement>('analyst-guardrail-pills');
  clearEl(pills);
  pills.appendChild(el('span', 'badge badge-ok', 'Read-Only Enforced'));
  pills.appendChild(el('span', 'badge badge-neutral', `Row Limit: ${preview.guardrails.rowLimit} (max ${preview.guardrails.maxRowLimit})`));
  pills.appendChild(el('span', 'badge badge-neutral', `Timeout: ${preview.guardrails.timeoutMs}ms`));
  pills.appendChild(el('span', 'badge badge-accent', 'RLS Shadow CTE Active'));

  const sqlText =
    preview.params.length > 0
      ? `${preview.sql}\n\nParameters: ${JSON.stringify(preview.params)}`
      : preview.sql;
  byId<HTMLPreElement>('analyst-sql-view').textContent = sqlText;
  byId<HTMLPreElement>('analyst-explain-view').textContent =
    preview.explainPlan.length > 0 ? preview.explainPlan.join('\n') : 'No EXPLAIN lines returned.';

  const cit = byId<HTMLDivElement>('analyst-citations-box');
  clearEl(cit);
  cit.appendChild(el('strong', undefined, 'Citations and Governance Trace'));
  cit.appendChild(el('div', undefined, `Tables: ${preview.citations.tables.join(', ') || 'none'}`));
  cit.appendChild(el('div', undefined, `Columns: ${preview.citations.columns.join(', ') || 'none'}`));
  if (preview.citations.relationships.length > 0) {
    cit.appendChild(
      el('div', undefined, `Relationships: ${preview.citations.relationships.join('; ')}`)
    );
  }
  cit.appendChild(
    el(
      'div',
      undefined,
      `Policy Filters: ${
        preview.citations.policyFilters.length > 0
          ? preview.citations.policyFilters.join('; ')
          : 'None (full read role)'
      }`
    )
  );
  for (const note of preview.citations.notes) {
    cit.appendChild(el('div', 'muted small', `Note: ${note}`));
  }
}

async function runAnalystExecute(): Promise<void> {
  if (!state.analystPreview) return;
  const errBox = byId<HTMLDivElement>('analyst-error');
  errBox.classList.add('hidden');

  const payload =
    state.analystPreview.mode === 'custom_sql'
      ? { mode: 'custom_sql', sql: state.analystPreview.sql }
      : { mode: 'natural_language', question: state.analystPreview.question };

  const res = await apiFetch<AnalystExec & { error?: string; code?: string }>(
    '/api/analyst/execute',
    'POST',
    payload
  );
  if (res.stale) return;

  if (!res.ok) {
    errBox.textContent = `${res.data.code ?? 'EXECUTION_BLOCKED'}: ${res.data.error ?? 'Execution failed.'}`;
    errBox.classList.remove('hidden');
    return;
  }

  const execData = res.data;
  renderAnalystPreview(execData);

  const card = byId<HTMLElement>('analyst-results-card');
  card.classList.remove('hidden');
  byId<HTMLSpanElement>('analyst-results-meta').textContent =
    `${execData.rowCount} row(s) in ${execData.durationMs}ms${execData.truncated ? ' (truncated at row cap)' : ''}`;

  const thead = byId<HTMLTableSectionElement>('analyst-results-head');
  const tbody = byId<HTMLTableSectionElement>('analyst-results-body');
  const emptyEl = byId<HTMLParagraphElement>('analyst-empty-rows');
  clearEl(thead);
  clearEl(tbody);

  const headTr = el('tr');
  for (const col of execData.columns) {
    const th = el('th', undefined, col);
    th.scope = 'col';
    headTr.appendChild(th);
  }
  thead.appendChild(headTr);

  if (execData.rows.length === 0) {
    emptyEl.classList.remove('hidden');
  } else {
    emptyEl.classList.add('hidden');
    for (const row of execData.rows) {
      const tr = el('tr');
      for (const col of execData.columns) {
        const val = row[col];
        tr.appendChild(el('td', undefined, val === null || val === undefined ? 'null' : String(val)));
      }
      tbody.appendChild(tr);
    }
  }
}

async function loadApprovals(): Promise<void> {
  const res = await apiFetch<{
    items: ApprovalItem[];
    summary?: {
      total: number;
      pending: number;
      approved: number;
      executed: number;
      rejected: number;
      failed: number;
      redacted: true;
      note: string;
    };
  }>('/api/approvals');
  if (res.stale) return;
  if (!res.ok) {
    clearEl(byId<HTMLDivElement>('approvals-list'));
    return;
  }

  const { items, summary } = res.data;
  const pendingCount = summary
    ? summary.pending
    : items.filter((i) => i.status === 'pending').length;
  byId<HTMLSpanElement>('pending-count-badge').textContent = String(pendingCount);

  const summaryCard = byId<HTMLDivElement>('approvals-summary-card');
  const listEl = byId<HTMLDivElement>('approvals-list');
  clearEl(summaryCard);
  clearEl(listEl);

  if (summary) {
    summaryCard.classList.remove('hidden');
    summaryCard.appendChild(el('h3', undefined, 'Redacted Approval Summary (Executive Viewer)'));
    summaryCard.appendChild(el('p', 'muted', summary.note));
    const row = el('div', 'scope-line');
    row.appendChild(el('span', 'badge badge-neutral', `Total: ${summary.total}`));
    row.appendChild(el('span', 'badge badge-warn', `Pending: ${summary.pending}`));
    row.appendChild(el('span', 'badge badge-ok', `Executed: ${summary.executed}`));
    row.appendChild(el('span', 'badge badge-err', `Rejected: ${summary.rejected}`));
    summaryCard.appendChild(row);
    return;
  }

  summaryCard.classList.add('hidden');
  if (items.length === 0) {
    const empty = el('div', 'card');
    empty.appendChild(
      el(
        'p',
        'muted',
        'No mutation approval requests visible for this role. Propose a mutation from the Schema and MCP tab.'
      )
    );
    listEl.appendChild(empty);
    return;
  }

  const isAdmin = state.role === 'admin';
  for (const item of items) {
    const card = el('article', 'approval-card');
    card.dataset.approvalId = item.id;
    card.dataset.status = item.status;

    const head = el('div', 'approval-head');
    head.appendChild(
      el('strong', undefined, `${item.operation.toUpperCase()} on ${item.targetTable} (${item.expectedAffectedRows} row previewed)`)
    );
    const statusClass =
      item.status === 'executed'
        ? 'badge badge-ok'
        : item.status === 'pending' || item.status === 'approved'
        ? 'badge badge-warn'
        : 'badge badge-err';
    head.appendChild(el('span', statusClass, item.status.toUpperCase()));
    card.appendChild(head);

    card.appendChild(
      el(
        'p',
        'muted small',
        `Requested by ${item.requestedByRole}${item.requestedByRegionId ? ` (region ${item.requestedByRegionId})` : ''} | Reason: ${item.reason}`
      )
    );
    card.appendChild(el('div', 'hash-line', `SHA-256 Binding Hash: ${item.statementHash}`));

    const codeBlock = el(
      'pre',
      'code-block',
      `${item.sqlStatement}\nParams: ${JSON.stringify(item.params)}\nPreview rows: ${JSON.stringify(item.preview.sampleRows)}`
    );
    card.appendChild(codeBlock);

    if (item.decisionReason) {
      card.appendChild(
        el(
          'p',
          'muted small',
          `Decision by ${item.reviewedBy ?? 'admin'}: ${item.decisionReason}${item.executionResult ? ` (${item.executionResult.rowsAffected} row(s) applied)` : ''}`
        )
      );
    }

    const actions = el('div', 'approval-actions');
    if (item.status === 'pending') {
      if (!isAdmin) {
        actions.appendChild(el('span', 'badge badge-warn', 'Admin role required to approve or reject'));
      } else {
        const reasonInput = el('input');
        reasonInput.type = 'text';
        reasonInput.placeholder = 'Decision or rejection reason';
        reasonInput.value = 'Reviewed dry-run preview';
        reasonInput.setAttribute('aria-label', `Decision reason for approval ${item.id}`);

        const approveExecBtn = el('button', 'btn btn-primary', 'Approve and Execute');
        approveExecBtn.type = 'button';
        approveExecBtn.addEventListener('click', () => handleApproveAndExecute(item.id, reasonInput.value));

        const rejectBtn = el('button', 'btn btn-danger', 'Reject');
        rejectBtn.type = 'button';
        rejectBtn.addEventListener('click', () => handleReject(item.id, reasonInput.value || 'Rejected by admin'));

        actions.appendChild(reasonInput);
        actions.appendChild(approveExecBtn);
        actions.appendChild(rejectBtn);
      }
    } else if (item.status === 'approved') {
      if (!isAdmin) {
        actions.appendChild(el('span', 'badge badge-warn', 'Admin role required to execute'));
      } else {
        const execBtn = el('button', 'btn btn-primary', 'Execute Once');
        execBtn.type = 'button';
        execBtn.addEventListener('click', () => handleExecuteOnly(item.id));
        actions.appendChild(execBtn);
      }
    } else if (item.status === 'executed') {
      actions.appendChild(el('span', 'badge badge-ok', 'Single-use execution completed'));
      if (isAdmin) {
        const replayBtn = el('button', 'btn btn-secondary', 'Verify Replay Block');
        replayBtn.type = 'button';
        replayBtn.addEventListener('click', () => handleExecuteOnly(item.id));
        actions.appendChild(replayBtn);
      }
    }

    card.appendChild(actions);
    listEl.appendChild(card);
  }
}

async function handleApproveAndExecute(id: string, reason: string): Promise<void> {
  const alertEl = byId<HTMLDivElement>('approvals-alert');
  alertEl.classList.add('hidden');

  const approveRes = await apiFetch<{ error?: string }>(`/api/approvals/${id}/approve`, 'POST', { reason });
  if (!approveRes.ok) {
    alertEl.textContent = approveRes.data.error ?? 'Approve failed.';
    alertEl.className = 'inline-alert alert-error';
    return;
  }
  const execRes = await apiFetch<{ error?: string; executionResult?: { rowsAffected: number } }>(
    `/api/approvals/${id}/execute`,
    'POST',
    {}
  );
  if (!execRes.ok) {
    alertEl.textContent = execRes.data.error ?? 'Execution failed.';
    alertEl.className = 'inline-alert alert-error';
  } else {
    alertEl.textContent = `Mutation ${id} approved and executed once (${execRes.data.executionResult?.rowsAffected ?? 0} row(s) updated).`;
    alertEl.className = 'inline-alert alert-ok';
  }
  await loadApprovals();
}

async function handleExecuteOnly(id: string): Promise<void> {
  const alertEl = byId<HTMLDivElement>('approvals-alert');
  const res = await apiFetch<{ error?: string; code?: string }>(`/api/approvals/${id}/execute`, 'POST', {});
  if (!res.ok) {
    alertEl.textContent = `${res.data.code ?? 'BLOCKED'}: ${res.data.error ?? 'Execution blocked.'}`;
    alertEl.className = 'inline-alert alert-error';
  } else {
    alertEl.textContent = `Mutation ${id} executed once.`;
    alertEl.className = 'inline-alert alert-ok';
  }
  await loadApprovals();
}

async function handleReject(id: string, reason: string): Promise<void> {
  const alertEl = byId<HTMLDivElement>('approvals-alert');
  const res = await apiFetch<{ error?: string }>(`/api/approvals/${id}/reject`, 'POST', { reason });
  if (!res.ok) {
    alertEl.textContent = res.data.error ?? 'Reject failed.';
    alertEl.className = 'inline-alert alert-error';
  } else {
    alertEl.textContent = `Mutation ${id} rejected. Target database was not modified.`;
    alertEl.className = 'inline-alert alert-warn';
  }
  await loadApprovals();
}

async function loadAudit(): Promise<void> {
  const res = await apiFetch<{ events?: AuditEvent[]; error?: string }>('/api/audit');
  if (res.stale) return;
  const banner = byId<HTMLDivElement>('audit-restricted-banner');
  const table = byId<HTMLTableElement>('audit-table');

  if (!res.ok) {
    state.auditEvents = [];
    banner.textContent = res.data.error ?? 'Audit log restricted for this role.';
    banner.classList.remove('hidden');
    table.classList.add('hidden');
    byId<HTMLParagraphElement>('audit-empty-state').classList.add('hidden');
    return;
  }

  banner.classList.add('hidden');
  table.classList.remove('hidden');
  state.auditEvents = res.data.events ?? [];
  renderAuditTable();
}

function renderAuditTable(): void {
  const body = byId<HTMLTableSectionElement>('audit-body');
  const empty = byId<HTMLParagraphElement>('audit-empty-state');
  clearEl(body);

  const filtered = state.auditEvents.filter((e) =>
    state.auditFilter === 'all' ? true : e.outcome === state.auditFilter
  );

  if (filtered.length === 0) {
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');

  for (const ev of filtered) {
    const tr = el('tr');
    tr.appendChild(el('td', 'small', ev.timestamp.replace('T', ' ').slice(0, 19)));
    tr.appendChild(el('td', undefined, ev.regionId ? `${ev.role} (r${ev.regionId})` : ev.role));
    tr.appendChild(el('td', undefined, ev.action));
    tr.appendChild(el('td', undefined, ev.target));
    const outcomeTd = el('td');
    const badgeCls =
      ev.outcome === 'allowed' ? 'badge badge-ok' : ev.outcome === 'denied' ? 'badge badge-err' : 'badge badge-warn';
    outcomeTd.appendChild(el('span', badgeCls, ev.outcome));
    tr.appendChild(outcomeTd);
    tr.appendChild(el('td', 'small', ev.detail));
    body.appendChild(tr);
  }
}

async function refreshActiveTab(): Promise<void> {
  const seq = ++state.refreshSeq;
  showLoadError(null);
  await loadWorkspace();
  if (seq !== state.refreshSeq) return;
  if (state.activeTab === 'bi') await loadDashboard();
  if (seq !== state.refreshSeq) return;
  if (state.activeTab === 'mcp') await loadSchema();
  if (seq !== state.refreshSeq) return;
  if (state.activeTab === 'approvals') await loadApprovals();
  if (seq !== state.refreshSeq) return;
  if (state.activeTab === 'audit') await loadAudit();
  if (seq !== state.refreshSeq) return;
  // Always keep pending count fresh
  if (state.activeTab !== 'approvals') await loadApprovals();
}

function activateTab(tabId: string): void {
  state.activeTab = tabId;
  const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'));
  for (const btn of buttons) {
    const selected = btn.dataset.tab === tabId;
    btn.setAttribute('aria-selected', String(selected));
    btn.tabIndex = selected ? 0 : -1;
    const panelId = btn.getAttribute('aria-controls');
    if (panelId) {
      const panel = byId<HTMLElement>(panelId);
      panel.classList.toggle('hidden', !selected);
      panel.hidden = !selected;
    }
  }
  void refreshActiveTab();
}

function wireEvents(): void {
  const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'));
  tabButtons.forEach((btn, idx) => {
    btn.addEventListener('click', () => activateTab(btn.dataset.tab ?? 'bi'));
    btn.addEventListener('keydown', (e) => {
      let nextIdx = idx;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabButtons.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabButtons.length - 1;
      else return;
      e.preventDefault();
      tabButtons[nextIdx].focus();
      activateTab(tabButtons[nextIdx].dataset.tab ?? 'bi');
    });
  });

  const handleRoleChange = () => {
    state.role = byId<HTMLSelectElement>('role-select').value as RoleName;
    state.regionId = byId<HTMLSelectElement>('region-select').value;
    updateRegionVisibility();
    // Clear stale cross-role analyst previews and MCP inspector output
    invalidateAnalystPreview(false);
    byId<HTMLElement>('analyst-preview-card').classList.add('hidden');
    byId<HTMLElement>('analyst-results-card').classList.add('hidden');
    byId<HTMLDivElement>('analyst-error').classList.add('hidden');
    byId<HTMLDivElement>('mcp-alert').classList.add('hidden');
    byId<HTMLPreElement>('mcp-request-view').textContent = 'No request sent yet.';
    byId<HTMLPreElement>('mcp-response-view').textContent = 'No response yet.';
    byId<HTMLDivElement>('approvals-alert').classList.add('hidden');
    void refreshActiveTab();
  };

  byId<HTMLSelectElement>('role-select').addEventListener('change', handleRoleChange);
  byId<HTMLSelectElement>('region-select').addEventListener('change', handleRoleChange);

  byId<HTMLButtonElement>('refresh-bi-btn').addEventListener('click', () => void loadDashboard());
  byId<HTMLButtonElement>('refresh-approvals-btn').addEventListener('click', () => void loadApprovals());
  byId<HTMLButtonElement>('refresh-audit-btn').addEventListener('click', () => void loadAudit());

  byId<HTMLButtonElement>('preset-mcp-read').addEventListener('click', () => applyMcpPreset('read'));
  byId<HTMLButtonElement>('preset-mcp-denied').addEventListener('click', () => applyMcpPreset('denied'));
  byId<HTMLButtonElement>('preset-mcp-propose').addEventListener('click', () => applyMcpPreset('propose'));
  byId<HTMLButtonElement>('preset-mcp-tools').addEventListener('click', () => applyMcpPreset('tools'));

  byId<HTMLSelectElement>('mcp-table-select').addEventListener('change', () => {
    const tbl = byId<HTMLSelectElement>('mcp-table-select').value;
    const tool = byId<HTMLSelectElement>('mcp-tool-select').value;
    if (tool === 'query_table') {
      byId<HTMLTextAreaElement>('mcp-args-input').value = JSON.stringify({ table: tbl, limit: 10 }, null, 2);
    } else if (tool === 'schema_overview') {
      byId<HTMLTextAreaElement>('mcp-args-input').value = JSON.stringify({ table: tbl }, null, 2);
    }
  });

  byId<HTMLFormElement>('mcp-runner-form').addEventListener('submit', (e) => void runMcpInvocation(e));

  byId<HTMLButtonElement>('mode-nl-btn').addEventListener('click', () => setAnalystMode('natural_language'));
  byId<HTMLButtonElement>('mode-sql-btn').addEventListener('click', () => setAnalystMode('custom_sql'));
  byId<HTMLTextAreaElement>('analyst-input').addEventListener('input', () => invalidateAnalystPreview(true));
  byId<HTMLFormElement>('analyst-form').addEventListener('submit', (e) => void runAnalystPreview(e));
  byId<HTMLButtonElement>('analyst-execute-btn').addEventListener('click', () => void runAnalystExecute());

  document.querySelectorAll<HTMLButtonElement>('.analyst-sample').forEach((chip) => {
    chip.addEventListener('click', () => {
      const mode = chip.dataset.mode === 'custom_sql' ? 'custom_sql' : 'natural_language';
      setAnalystMode(mode);
      byId<HTMLTextAreaElement>('analyst-input').value = chip.dataset.text ?? '';
      invalidateAnalystPreview(false);
    });
  });

  document.querySelectorAll<HTMLButtonElement>('.audit-filter').forEach((chip) => {
    chip.addEventListener('click', () => {
      document.querySelectorAll('.audit-filter').forEach((c) => c.classList.remove('active'));
      chip.classList.add('active');
      state.auditFilter = (chip.dataset.outcome as 'all' | 'allowed' | 'denied') ?? 'all';
      renderAuditTable();
    });
  });
}

async function bootstrap(): Promise<void> {
  updateRegionVisibility();
  wireEvents();
  await loadWorkspace();
  await Promise.all([loadDashboard(), loadSchema(), loadApprovals()]);
}

void bootstrap();
