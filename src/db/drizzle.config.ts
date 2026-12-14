import 'dotenv/config';
import { defineConfig } from 'drizzle-kit';

const connectionUrl =
  process.env.MIGRATION_DATABASE_URL ||
  process.env.SUPABASE_DB_URL ||
  process.env.DATABASE_URL ||
  '';

if (!connectionUrl) {
  throw new Error(
    'Set MIGRATION_DATABASE_URL, SUPABASE_DB_URL, or DATABASE_URL in .env before running drizzle-kit migrations.'
  );
}

export default defineConfig({
  schema: './src/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
  schemaFilter: ['public'],
  dbCredentials: {
    url: connectionUrl,
  },
  verbose: true,
  strict: true,
});
