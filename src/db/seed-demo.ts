import { existsSync, mkdirSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface SeedOptions {
  overwrite?: boolean;
}

export interface SeedSummary {
  dbPath: string;
  seeded: boolean;
  tableCounts: Record<string, number>;
}

export function seedDemoDatabase(dbPath: string, options: SeedOptions = {}): SeedSummary {
  const overwrite = options.overwrite === true;
  mkdirSync(dirname(dbPath), { recursive: true });

  if (overwrite && existsSync(dbPath)) {
    unlinkSync(dbPath);
  }

  const alreadyExists = existsSync(dbPath);
  const db = new DatabaseSync(dbPath);
  try {
    db.exec('PRAGMA foreign_keys = ON;');

    if (alreadyExists && !overwrite) {
      const existing = db
        .prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'table' AND name = 'regions'")
        .get() as { count: number };
      if (existing.count > 0) {
        return {
          dbPath,
          seeded: false,
          tableCounts: collectCounts(db),
        };
      }
    }

    db.exec(`
      CREATE TABLE regions (
        id INTEGER PRIMARY KEY,
        code TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        country TEXT NOT NULL
      );

      CREATE TABLE properties (
        id INTEGER PRIMARY KEY,
        region_id INTEGER NOT NULL REFERENCES regions(id),
        code TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        asset_class TEXT NOT NULL,
        city TEXT NOT NULL,
        valuation_eur REAL NOT NULL,
        opened_on TEXT NOT NULL
      );

      CREATE TABLE units (
        id INTEGER PRIMARY KEY,
        property_id INTEGER NOT NULL REFERENCES properties(id),
        unit_code TEXT NOT NULL UNIQUE,
        floor_area_sqm REAL NOT NULL,
        monthly_rent_eur REAL NOT NULL,
        occupancy_status TEXT NOT NULL
      );

      CREATE TABLE tenants (
        id INTEGER PRIMARY KEY,
        company_name TEXT NOT NULL,
        sector TEXT NOT NULL,
        contact_name TEXT NOT NULL,
        contact_email TEXT NOT NULL,
        phone TEXT NOT NULL,
        region_id INTEGER NOT NULL REFERENCES regions(id)
      );

      CREATE TABLE leases (
        id INTEGER PRIMARY KEY,
        unit_id INTEGER NOT NULL REFERENCES units(id),
        tenant_id INTEGER NOT NULL REFERENCES tenants(id),
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        monthly_rent_eur REAL NOT NULL,
        status TEXT NOT NULL
      );

      CREATE TABLE maintenance_tickets (
        id INTEGER PRIMARY KEY,
        property_id INTEGER NOT NULL REFERENCES properties(id),
        unit_id INTEGER REFERENCES units(id),
        category TEXT NOT NULL,
        priority TEXT NOT NULL,
        status TEXT NOT NULL,
        estimated_cost_eur REAL NOT NULL,
        created_on TEXT NOT NULL
      );

      CREATE TABLE rent_invoices (
        id INTEGER PRIMARY KEY,
        lease_id INTEGER NOT NULL REFERENCES leases(id),
        billing_month TEXT NOT NULL,
        amount_eur REAL NOT NULL,
        status TEXT NOT NULL,
        issued_on TEXT NOT NULL
      );
    `);

    const insertRegion = db.prepare('INSERT INTO regions (id, code, name, country) VALUES (?, ?, ?, ?)');
    const regions: Array<[number, string, string, string]> = [
      [1, 'PT-LIS', 'Lisbon Metro', 'Portugal'],
      [2, 'PT-OPO', 'Porto North', 'Portugal'],
    ];
    for (const row of regions) insertRegion.run(...row);

    const insertProperty = db.prepare(
      'INSERT INTO properties (id, region_id, code, name, asset_class, city, valuation_eur, opened_on) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );
    const properties: Array<[number, number, string, string, string, string, number, string]> = [
      [1, 1, 'LIS-OFF-01', 'Tejo Commerce Tower', 'office', 'Lisbon', 18500000, '2021-03-15'],
      [2, 1, 'LIS-LOG-02', 'Alverca Logistics Hub', 'logistics', 'Vila Franca de Xira', 14200000, '2022-06-01'],
      [3, 1, 'LIS-RET-03', 'Avenida Promenade Retail', 'retail', 'Lisbon', 11900000, '2020-11-10'],
      [4, 2, 'OPO-OFF-01', 'Douro Tech Park', 'office', 'Porto', 13400000, '2022-02-20'],
      [5, 2, 'OPO-LOG-02', 'Maia Distribution Center', 'logistics', 'Maia', 12800000, '2023-01-12'],
      [6, 2, 'OPO-MIX-03', 'Boavista Mixed Plaza', 'mixed_use', 'Porto', 9700000, '2021-09-05'],
    ];
    for (const row of properties) insertProperty.run(...row);

    const insertUnit = db.prepare(
      'INSERT INTO units (id, property_id, unit_code, floor_area_sqm, monthly_rent_eur, occupancy_status) VALUES (?, ?, ?, ?, ?, ?)'
    );
    const units: Array<[number, number, string, number, number, string]> = [
      [1, 1, 'TCT-101', 420, 12600, 'occupied'],
      [2, 1, 'TCT-202', 360, 10800, 'occupied'],
      [3, 1, 'TCT-303', 280, 8400, 'vacant'],
      [4, 2, 'ALH-A1', 1200, 15600, 'occupied'],
      [5, 2, 'ALH-A2', 950, 12350, 'occupied'],
      [6, 3, 'APR-G1', 310, 11400, 'occupied'],
      [7, 4, 'DTP-101', 450, 10350, 'occupied'],
      [8, 4, 'DTP-204', 320, 7680, 'occupied'],
      [9, 5, 'MDC-B1', 1400, 14700, 'occupied'],
      [10, 5, 'MDC-B2', 1100, 11550, 'vacant'],
      [11, 6, 'BMP-101', 290, 6960, 'occupied'],
      [12, 6, 'BMP-202', 260, 6240, 'maintenance'],
    ];
    for (const row of units) insertUnit.run(...row);

    const insertTenant = db.prepare(
      'INSERT INTO tenants (id, company_name, sector, contact_name, contact_email, phone, region_id) VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    const tenants: Array<[number, string, string, string, string, string, number]> = [
      [1, 'Atlantis Cloud Systems', 'technology', 'Ana Ribeiro', 'ops.atlantis@example.com', '+351 210 555 0101', 1],
      [2, 'Tagus Advisory Group', 'consulting', 'Bruno Ferreira', 'finance.tagus@example.com', '+351 210 555 0102', 1],
      [3, 'Iberia Freight Lines', 'logistics', 'Carla Mendes', 'dispatch.iberia@example.com', '+351 210 555 0103', 1],
      [4, 'Lusitania Cold Chain', 'logistics', 'Diogo Almeida', 'accounts.lusitania@example.com', '+351 210 555 0104', 1],
      [5, 'Solstice Atelier Retail', 'retail', 'Ines Carvalho', 'store.solstice@example.com', '+351 210 555 0105', 1],
      [6, 'Norte Data Robotics', 'technology', 'Joao Teixeira', 'billing.norte@example.com', '+351 220 555 0201', 2],
      [7, 'Douro BioLabs', 'healthcare', 'Marta Sousa', 'admin.dourobiolabs@example.com', '+351 220 555 0202', 2],
      [8, 'Minho Express Cargo', 'logistics', 'Nuno Oliveira', 'fleet.minho@example.com', '+351 220 555 0203', 2],
      [9, 'Boavista Design Collective', 'creative', 'Sofia Martins', 'studio.boavista@example.com', '+351 220 555 0204', 2],
    ];
    for (const row of tenants) insertTenant.run(...row);

    const insertLease = db.prepare(
      'INSERT INTO leases (id, unit_id, tenant_id, start_date, end_date, monthly_rent_eur, status) VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    const leases: Array<[number, number, number, string, string, number, string]> = [
      [1, 1, 1, '2025-01-01', '2027-12-31', 12600, 'active'],
      [2, 2, 2, '2025-03-01', '2028-02-28', 10800, 'active'],
      [3, 4, 3, '2024-07-01', '2027-06-30', 15600, 'active'],
      [4, 5, 4, '2025-02-01', '2028-01-31', 12350, 'active'],
      [5, 6, 5, '2024-09-01', '2027-08-31', 11400, 'active'],
      [6, 7, 6, '2025-01-01', '2027-12-31', 10350, 'active'],
      [7, 8, 7, '2025-04-01', '2028-03-31', 7680, 'active'],
      [8, 9, 8, '2024-11-01', '2027-10-31', 14700, 'active'],
      [9, 11, 9, '2025-05-01', '2028-04-30', 6960, 'active'],
    ];
    for (const row of leases) insertLease.run(...row);

    const insertTicket = db.prepare(
      'INSERT INTO maintenance_tickets (id, property_id, unit_id, category, priority, status, estimated_cost_eur, created_on) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );
    const tickets: Array<[number, number, number | null, string, string, string, number, string]> = [
      [1, 1, 1, 'hvac', 'high', 'open', 4200, '2026-07-12'],
      [2, 1, 3, 'electrical', 'medium', 'in_progress', 1850, '2026-08-03'],
      [3, 2, 4, 'dock_door', 'high', 'open', 5600, '2026-08-19'],
      [4, 3, 6, 'plumbing', 'low', 'resolved', 920, '2026-09-07'],
      [5, 2, 5, 'fire_safety', 'high', 'open', 3100, '2026-10-14'],
      [6, 1, null, 'elevator', 'medium', 'resolved', 2750, '2026-11-02'],
      [7, 4, 7, 'hvac', 'high', 'open', 3900, '2026-07-22'],
      [8, 5, 9, 'roofing', 'high', 'in_progress', 6400, '2026-09-18'],
      [9, 6, 12, 'electrical', 'medium', 'open', 2400, '2026-10-25'],
      [10, 4, 8, 'plumbing', 'low', 'resolved', 780, '2026-11-16'],
      [11, 5, 10, 'dock_door', 'medium', 'open', 2950, '2026-12-04'],
      [12, 6, 11, 'hvac', 'low', 'resolved', 1150, '2026-12-11'],
    ];
    for (const row of tickets) insertTicket.run(...row);

    const insertInvoice = db.prepare(
      'INSERT INTO rent_invoices (id, lease_id, billing_month, amount_eur, status, issued_on) VALUES (?, ?, ?, ?, ?, ?)'
    );
    const months = ['2026-07', '2026-08', '2026-09', '2026-10', '2026-11', '2026-12'];
    let invoiceId = 1;
    for (const month of months) {
      for (const lease of leases) {
        const leaseId = lease[0];
        const rent = lease[5];
        let status = 'paid';
        if (month === '2026-12' && (leaseId === 2 || leaseId === 7)) {
          status = 'pending';
        } else if (month === '2026-11' && (leaseId === 4 || leaseId === 8)) {
          status = 'overdue';
        }
        insertInvoice.run(invoiceId, leaseId, month, rent, status, `${month}-01`);
        invoiceId += 1;
      }
    }

    return {
      dbPath,
      seeded: true,
      tableCounts: collectCounts(db),
    };
  } finally {
    db.close();
  }
}

function collectCounts(db: DatabaseSync): Record<string, number> {
  const tables = [
    'regions',
    'properties',
    'units',
    'tenants',
    'leases',
    'maintenance_tickets',
    'rent_invoices',
  ];
  const counts: Record<string, number> = {};
  for (const table of tables) {
    const row = db.prepare(`SELECT COUNT(*) AS count FROM "${table}"`).get() as { count: number };
    counts[table] = Number(row.count);
  }
  return counts;
}
