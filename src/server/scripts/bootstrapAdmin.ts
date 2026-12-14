/**
 * Secure One-Time SUPER_ADMIN Bootstrap Script
 *
 * Usage:
 *   BOOTSTRAP_ADMIN_EMAIL=security.lead@yourdomain.com \
 *   BOOTSTRAP_ADMIN_PASSWORD="<strong-12+-char-password>" \
 *   npm run db:bootstrap-admin
 *
 * Public registration NEVER creates administrator accounts.
 * Use this controlled CLI command to provision the initial SUPER_ADMIN with an
 * Argon2id password hash. Idempotent by default: never overwrites an existing
 * administrator account unless `--rotate-password` is explicitly passed.
 * Never prints passwords or cryptographic secrets to stdout/stderr.
 */

import 'dotenv/config';
import crypto from 'node:crypto';
import { closeDatabasePool, isPostgresConfigured } from '../../db/connection.ts';
import {
  applyInitialMigration,
  verifySchemaInitialized,
} from '../../db/pgRepository.ts';
import { DEFAULT_ORG_ID, store } from '../db/store';
import { hashPassword } from '../security/crypto';

export function validateBootstrapPasswordStrength(password: string): string | null {
  if (password.length < 12) {
    return 'BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters long for SUPER_ADMIN bootstrap.';
  }
  if (password.length > 128) {
    return 'BOOTSTRAP_ADMIN_PASSWORD must be at most 128 characters long.';
  }
  if (!/[A-Z]/.test(password)) {
    return 'BOOTSTRAP_ADMIN_PASSWORD must include at least one uppercase letter.';
  }
  if (!/[a-z]/.test(password)) {
    return 'BOOTSTRAP_ADMIN_PASSWORD must include at least one lowercase letter.';
  }
  if (!/[0-9]/.test(password)) {
    return 'BOOTSTRAP_ADMIN_PASSWORD must include at least one digit.';
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    return 'BOOTSTRAP_ADMIN_PASSWORD must include at least one special character.';
  }
  return null;
}

async function main() {
  const email = String(process.env.BOOTSTRAP_ADMIN_EMAIL ?? '').trim().toLowerCase();
  const password = String(process.env.BOOTSTRAP_ADMIN_PASSWORD ?? '');
  const name = String(process.env.BOOTSTRAP_ADMIN_NAME ?? 'Platform Super Admin').trim();
  const rotatePassword = process.argv.includes('--rotate-password');
  const allowAdditionalAdmin = process.argv.includes('--allow-additional-admin');

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error('Set a valid BOOTSTRAP_ADMIN_EMAIL environment variable.');
  }

  const passwordError = validateBootstrapPasswordStrength(password);
  if (passwordError) {
    throw new Error(passwordError);
  }

  if (isPostgresConfigured()) {
    if (process.env.SKIP_STARTUP_MIGRATIONS === 'true') {
      const ready = await verifySchemaInitialized();
      if (!ready) {
        throw new Error(
          'Database schema is not initialized and SKIP_STARTUP_MIGRATIONS=true is set. Run migrations with MIGRATION_DATABASE_URL first.'
        );
      }
    } else {
      await applyInitialMigration();
    }
    await store.initializeAsync({ skipEnvBootstrap: true });
  } else {
    await store.initializeAsync({ skipEnvBootstrap: true });
  }

  const existing = store.state.users.find((u) => u.email === email);
  const existingAdmins = store.state.users.filter(
    (u) => u.organizationId === DEFAULT_ORG_ID && u.role === 'SUPER_ADMIN'
  );

  if (existing) {
    if (existing.role === 'SUPER_ADMIN') {
      if (!rotatePassword) {
        console.log(
          `SUPER_ADMIN '${email}' already exists (no changes made). Pass --rotate-password to explicitly rotate its password.`
        );
        await closeDatabasePool();
        return;
      }
      existing.passwordHash = await hashPassword(password);
      existing.name = name || existing.name;
      await store.persistAsync();
      console.log(
        `Rotated Argon2id credentials for existing SUPER_ADMIN '${email}'. Unset BOOTSTRAP_ADMIN_PASSWORD from your environment.`
      );
      await closeDatabasePool();
      return;
    }

    throw new Error(
      `An account for '${email}' already exists with role '${existing.role}'. Refusing to overwrite or escalate an existing non-admin account via bootstrap.`
    );
  }

  if (existingAdmins.length > 0 && !allowAdditionalAdmin) {
    console.log(
      `A SUPER_ADMIN account already exists for organization '${DEFAULT_ORG_ID}' (idempotent skip; no duplicate admin created). Pass --allow-additional-admin to provision another SUPER_ADMIN.`
    );
    await closeDatabasePool();
    return;
  }

  const argonHash = await hashPassword(password);
  const now = new Date().toISOString();
  store.state.users.push({
    id: `usr_admin_${crypto.randomBytes(6).toString('hex')}`,
    organizationId: DEFAULT_ORG_ID,
    email,
    name,
    role: 'SUPER_ADMIN',
    passwordHash: argonHash,
    createdAt: now,
  });
  await store.persistAsync();
  console.log(
    `Bootstrapped initial SUPER_ADMIN account '${email}' (Argon2id). Immediately unset BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD from your deployment environment.`
  );

  await closeDatabasePool();
}

main().catch(async (err) => {
  console.error('Bootstrap failed:', err instanceof Error ? err.message : 'Unknown error');
  await closeDatabasePool();
  process.exit(1);
});
