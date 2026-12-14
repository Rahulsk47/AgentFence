/**
 * Reproducible PostgreSQL / Supabase Initialization & Seed Script
 *
 * Usage:
 *   npm run db:seed
 */

import 'dotenv/config';
import { closeDatabasePool, isPostgresConfigured } from '../../db/connection.ts';
import { applyInitialMigration, countPostgresRows } from '../../db/pgRepository.ts';
import { isProductionEnvironment, store } from '../db/store';

async function main() {
  if (isProductionEnvironment()) {
    throw new Error(
      'Refusing to execute development demo seed script (db:seed) when NODE_ENV=production. Production databases must never be populated with demo agents or demo credentials. Use db:bootstrap-admin to provision your initial SUPER_ADMIN.'
    );
  }

  if (!isPostgresConfigured()) {
    throw new Error(
      'Set SUPABASE_DB_URL or DATABASE_URL before running db:seed.'
    );
  }

  console.log('1/3 Applying PostgreSQL schema & RLS migration...');
  await applyInitialMigration();

  console.log('2/3 Hydrating & seeding baseline AgentFence data (development/test only)...');
  await store.initializeAsync();
  store.seedDemoOperationalData();
  await store.persistAsync();

  console.log('3/3 Verifying PostgreSQL table row counts...');
  const counts = await countPostgresRows();
  console.log(JSON.stringify(counts, null, 2));

  await closeDatabasePool();
}

main().catch(async (err) => {
  console.error('Seed failed:', err.message);
  await closeDatabasePool();
  process.exit(1);
});
