import type {
  CategoryChart,
  CategorySlice,
  ColumnSchema,
  DashboardModel,
  KpiCard,
  PrincipalContext,
  SchemaCatalog,
  TableSchema,
  TimeSeriesChart,
  TimeSeriesPoint,
} from '../types.js';
import type { DatabaseAdapter } from '../db/adapter.js';
import {
  PolicyError,
  compileRlsPredicate,
  describePrincipalScope,
  getDeniedColumns,
  type RlsCompilation,
} from '../governance/policy.js';

export const INFORMATIONAL_DISCLAIMER =
  'Informational analytics only. Sorbeno Query Desk dashboards and SQL analyst answers make no legal, tax, accounting, or statutory certification claims.';

function isNumericType(type: string): boolean {
  return /INT(?!ERVAL)|REAL|FLOAT|DOUBLE|DEC|NUM/.test(type.toUpperCase()) && !/POINT/i.test(type);
}

function isDateColumn(col: ColumnSchema): boolean {
  const n = col.name.toLowerCase();
  const t = col.type.toUpperCase();
  return (
    t.includes('DATE') ||
    t.includes('TIME') ||
    n.endsWith('_on') ||
    n.endsWith('_date') ||
    n.endsWith('_month') ||
    n.endsWith('_at')
  );
}

function isCategoryColumn(col: ColumnSchema, fkCols: Set<string>): boolean {
  if (col.isPrimaryKey || fkCols.has(col.name)) return false;
  if (isNumericType(col.type) || isDateColumn(col)) return false;
  const n = col.name.toLowerCase();
  if (/(email|phone|contact_name|company_name|code|name)$/.test(n)) return false;
  return true;
}

function isMetricColumn(col: ColumnSchema, fkCols: Set<string>): boolean {
  if (col.isPrimaryKey || fkCols.has(col.name)) return false;
  if (!isNumericType(col.type)) return false;
  const n = col.name.toLowerCase();
  return !n.endsWith('_id');
}

function formatNumber(val: number, unit: KpiCard['unit']): string {
  const rounded = Math.round(val);
  if (unit === 'currency_eur') {
    return `EUR ${rounded.toLocaleString('en-US')}`;
  }
  if (unit === 'sqm') {
    return `${rounded.toLocaleString('en-US')} sqm`;
  }
  if (unit === 'percent') {
    return `${Math.round(val * 10) / 10}%`;
  }
  return rounded.toLocaleString('en-US');
}

function humanize(ident: string): string {
  return ident
    .replace(/_eur$/i, '')
    .replace(/_sqm$/i, '')
    .split('_')
    .map((part) => (part ? part[0].toUpperCase() + part.slice(1) : ''))
    .join(' ');
}

export class DashboardEngine {
  private readonly adapter: DatabaseAdapter;

  constructor(adapter: DatabaseAdapter) {
    this.adapter = adapter;
  }

  public async buildDashboard(
    catalog: SchemaCatalog,
    principal: PrincipalContext
  ): Promise<DashboardModel> {
    const q = (ident: string) => this.adapter.quoteIdentifier(ident);
    const kpis: KpiCard[] = [];
    const timeSeries: TimeSeriesChart[] = [];
    const categoryBreakdowns: CategoryChart[] = [];
    const entityCoverage: DashboardModel['entityCoverage'] = [];
    const hiddenTables: string[] = [];

    const candidateTimeSeries: Array<{ priority: number; chart: TimeSeriesChart }> = [];
    const candidateCategories: Array<{ priority: number; chart: CategoryChart }> = [];

    for (const table of catalog.tables) {
      const denied = getDeniedColumns(table.name, principal);
      let rls: RlsCompilation;
      try {
        rls = compileRlsPredicate(table, principal, catalog, this.adapter.dialect, table.name, false);
      } catch (err) {
        // One table without a region path must not take down the rest of a scoped dashboard.
        if (err instanceof PolicyError && err.code === 'RLS_UNREACHABLE_TABLE') {
          hiddenTables.push(table.name);
          continue;
        }
        throw err;
      }
      const whereSql = rls.clause ? ` WHERE ${rls.clause}` : '';

      const countRes = await this.adapter.executeRead(
        `SELECT COUNT(*) AS cnt FROM ${q(table.name)}${whereSql}`,
        rls.params
      );
      const visibleRowCount = Number(countRes.rows[0]?.cnt ?? 0);

      entityCoverage.push({
        table: table.name,
        visibleRowCount,
        columnCount: table.columns.length - denied.length,
        restrictedColumns: denied,
      });

      const fkCols = new Set(table.foreignKeys.map((fk) => fk.column));
      const allowedCols = table.columns.filter((c) => !denied.includes(c.name));
      const metricCols = allowedCols.filter((c) => isMetricColumn(c, fkCols));
      const dateCols = allowedCols.filter((c) => isDateColumn(c));
      const catCols = allowedCols.filter((c) => isCategoryColumn(c, fkCols));

      // Primary KPI cards: numeric sums + key entity counts
      for (const mCol of metricCols) {
        if (kpis.length >= 6) break;
        const sumRes = await this.adapter.executeRead(
          `SELECT COALESCE(SUM(${q(table.name)}.${q(mCol.name)}), 0) AS total FROM ${q(table.name)}${whereSql}`,
          rls.params
        );
        const total = Number(sumRes.rows[0]?.total ?? 0);
        const unit: KpiCard['unit'] = mCol.name.toLowerCase().endsWith('_eur')
          ? 'currency_eur'
          : mCol.name.toLowerCase().endsWith('_sqm')
          ? 'sqm'
          : 'count';
        kpis.push({
          id: `${table.name}_${mCol.name}_sum`,
          label: `${humanize(table.name)}: Total ${humanize(mCol.name)}`,
          value: total,
          formattedValue: formatNumber(total, unit),
          unit,
          sourceTable: table.name,
          sourceColumn: mCol.name,
        });
      }

      // Collect candidate time-series charts across all tables
      if (dateCols.length > 0) {
        const dCol =
          dateCols.find((c) => c.name.toLowerCase().includes('month')) ??
          dateCols.find((c) => c.name.toLowerCase().includes('created')) ??
          dateCols[0];
        const primaryMetric = metricCols[0] ?? null;
        const chart = await this.buildTimeSeriesChart(table, dCol, primaryMetric, whereSql, rls.params);
        if (chart.points.length >= 2) {
          const priority =
            (dCol.name.toLowerCase().includes('month') ? 3 : dCol.name.toLowerCase().includes('created') ? 2 : 1) * 10 +
            (primaryMetric ? 5 : 0);
          candidateTimeSeries.push({ priority, chart });
        }
      }

      // Collect candidate category breakdowns across all tables
      if (catCols.length > 0) {
        const cCol =
          catCols.find((c) => /asset_class|category|sector|priority|status/.test(c.name.toLowerCase())) ??
          catCols[0];
        const primaryMetric = metricCols[0] ?? null;
        const chart = await this.buildCategoryChart(table, cCol, primaryMetric, whereSql, rls.params);
        if (chart.slices.length >= 1) {
          const diversityBonus = chart.slices.length >= 2 ? 20 : 0;
          const semanticBonus = /asset_class|category/.test(cCol.name.toLowerCase()) ? 10 : 5;
          candidateCategories.push({
            priority: diversityBonus + semanticBonus + Math.min(chart.slices.length, 6),
            chart,
          });
        }
      }
    }

    candidateTimeSeries.sort((a, b) => b.priority - a.priority || a.chart.id.localeCompare(b.chart.id));
    for (const item of candidateTimeSeries.slice(0, 2)) {
      timeSeries.push(item.chart);
    }

    candidateCategories.sort((a, b) => b.priority - a.priority || a.chart.id.localeCompare(b.chart.id));
    for (const item of candidateCategories.slice(0, 2)) {
      categoryBreakdowns.push(item.chart);
    }

    // Ensure at least key row-count KPIs appear when schema has few numeric columns
    for (const cov of entityCoverage) {
      if (kpis.length >= 6) break;
      if (kpis.some((k) => k.id === `${cov.table}_count`)) continue;
      kpis.push({
        id: `${cov.table}_count`,
        label: `${humanize(cov.table)} Records`,
        value: cov.visibleRowCount,
        formattedValue: formatNumber(cov.visibleRowCount, 'count'),
        unit: 'count',
        sourceTable: cov.table,
      });
    }

    return {
      generatedAt: new Date().toISOString(),
      databaseLabel: catalog.databaseLabel,
      dialect: catalog.dialect,
      principal,
      scopeDescription: describePrincipalScope(principal),
      disclaimer: INFORMATIONAL_DISCLAIMER,
      kpis: kpis.slice(0, 6),
      timeSeries,
      categoryBreakdowns,
      entityCoverage,
      hiddenTables,
    };
  }

  private async buildTimeSeriesChart(
    table: TableSchema,
    dateCol: ColumnSchema,
    metricCol: ColumnSchema | null,
    whereSql: string,
    params: unknown[]
  ): Promise<TimeSeriesChart> {
    const q = (ident: string) => this.adapter.quoteIdentifier(ident);
    const castType = this.adapter.dialect === 'mysql' ? 'CHAR' : 'TEXT';
    const periodExpr = `SUBSTR(CAST(${q(table.name)}.${q(dateCol.name)} AS ${castType}), 1, 7)`;
    const metricExpr = metricCol
      ? `COALESCE(SUM(${q(table.name)}.${q(metricCol.name)}), 0)`
      : 'COUNT(*)';

    // Select latest 12 periods via DESC LIMIT 12 then reverse chronologically
    const sql = `SELECT ${periodExpr} AS period, ${metricExpr} AS val, COUNT(*) AS cnt
                 FROM ${q(table.name)}${whereSql}
                 GROUP BY ${periodExpr}
                 ORDER BY period DESC
                 LIMIT 12`;
    const res = await this.adapter.executeRead(sql, params);
    const points: TimeSeriesPoint[] = res.rows
      .map((r) => ({
        period: String(r.period ?? 'unknown'),
        value: Math.round(Number(r.val ?? 0) * 100) / 100,
        count: Number(r.cnt ?? 0),
      }))
      .reverse();

    const unit: TimeSeriesChart['unit'] =
      metricCol && metricCol.name.toLowerCase().endsWith('_eur') ? 'currency_eur' : 'count';

    return {
      id: `ts_${table.name}_${dateCol.name}`,
      title: `${humanize(table.name)} Trend by ${humanize(dateCol.name)}`,
      subtitle: metricCol
        ? `Monthly total ${humanize(metricCol.name)} (${table.name}.${metricCol.name})`
        : `Monthly record count (${table.name})`,
      table: table.name,
      dateColumn: dateCol.name,
      metricColumn: metricCol ? metricCol.name : null,
      metricLabel: metricCol ? humanize(metricCol.name) : 'Records',
      unit,
      points,
    };
  }

  private async buildCategoryChart(
    table: TableSchema,
    catCol: ColumnSchema,
    metricCol: ColumnSchema | null,
    whereSql: string,
    params: unknown[]
  ): Promise<CategoryChart> {
    const q = (ident: string) => this.adapter.quoteIdentifier(ident);
    const castType = this.adapter.dialect === 'mysql' ? 'CHAR' : 'TEXT';
    const metricExpr = metricCol
      ? `COALESCE(SUM(${q(table.name)}.${q(metricCol.name)}), 0)`
      : 'COUNT(*)';

    // Group by the text cast: Postgres json columns have no equality operator.
    const labelExpr = `CAST(${q(table.name)}.${q(catCol.name)} AS ${castType})`;
    const sql = `SELECT ${labelExpr} AS label,
                        ${metricExpr} AS val,
                        COUNT(*) AS cnt
                 FROM ${q(table.name)}${whereSql}
                 GROUP BY ${labelExpr}
                 ORDER BY val DESC`;
    const res = await this.adapter.executeRead(sql, params);
    const rawSlices: CategorySlice[] = res.rows.map((r) => ({
      label: String(r.label ?? 'unspecified'),
      value: Math.round(Number(r.val ?? 0) * 100) / 100,
      count: Number(r.cnt ?? 0),
    }));

    // Cap at top 6 categories + Other so SVG labels remain crisp on any schema
    let slices = rawSlices;
    if (rawSlices.length > 6) {
      const top = rawSlices.slice(0, 6);
      const rest = rawSlices.slice(6);
      const otherVal = rest.reduce((acc, s) => acc + s.value, 0);
      const otherCnt = rest.reduce((acc, s) => acc + s.count, 0);
      slices = [...top, { label: 'Other', value: Math.round(otherVal * 100) / 100, count: otherCnt }];
    }

    const unit: CategoryChart['unit'] =
      metricCol && metricCol.name.toLowerCase().endsWith('_eur') ? 'currency_eur' : 'count';

    return {
      id: `cat_${table.name}_${catCol.name}`,
      title: `${humanize(table.name)} by ${humanize(catCol.name)}`,
      subtitle: metricCol
        ? `Sum of ${humanize(metricCol.name)} grouped by ${table.name}.${catCol.name}`
        : `Record count grouped by ${table.name}.${catCol.name}`,
      table: table.name,
      categoryColumn: catCol.name,
      metricColumn: metricCol ? metricCol.name : null,
      metricLabel: metricCol ? humanize(metricCol.name) : 'Records',
      unit,
      slices,
    };
  }
}
