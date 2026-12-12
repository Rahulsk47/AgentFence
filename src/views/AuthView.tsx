import React, { useEffect, useState } from 'react';
import { ArrowLeft, KeyRound, ShieldCheck } from 'lucide-react';
import { AgentFenceLogo } from '../components/AgentFenceLogo';
import { apiFetch, saveSession, type StoredSession } from '../lib/api';

interface AuthViewProps {
  onAuthenticated: (session: StoredSession) => void;
  onBackToLanding: () => void;
}

interface DevDemoAccount {
  kind: 'admin' | 'analyst';
  label: string;
  email: string;
  password: string;
}

export function AuthView({ onAuthenticated, onBackToLanding }: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [devDemoAccounts, setDevDemoAccounts] = useState<DevDemoAccount[]>([]);

  useEffect(() => {
    if (!import.meta.env.DEV) return;
    let active = true;
    fetch('/api/dev/demo-accounts')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && Array.isArray(data?.accounts)) {
          setDevDemoAccounts(data.accounts);
        }
      })
      .catch(() => {
        // Ignore in production or when endpoint is disabled
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError('Please enter a valid work email address.');
      return;
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (mode === 'register' && name.trim().length < 2) {
      setError('Please enter your full name (at least 2 characters).');
      return;
    }

    setSubmitting(true);
    try {
      const endpoint =
        mode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const body =
        mode === 'login'
          ? { email: email.trim(), password }
          : { email: email.trim(), password, name: name.trim() };

      const data = await apiFetch<StoredSession>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      saveSession(data);
      onAuthenticated(data);
    } catch (err: any) {
      setError(err?.message || 'Authentication failed. Please check credentials.');
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemoAccount = (account: DevDemoAccount) => {
    if (!import.meta.env.DEV) return;
    setMode('login');
    setError(null);
    setEmail(account.email);
    setPassword(account.password);
  };

  return (
    <div className="min-h-screen bg-[#060B17] text-slate-100 flex flex-col">
      <header className="px-6 h-16 flex items-center justify-between border-b border-slate-800/80">
        <button
          type="button"
          onClick={onBackToLanding}
          className="inline-flex items-center gap-2 text-sm text-slate-400 hover:text-slate-100 transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Overview
        </button>
        <AgentFenceLogo size={26} />
        <div className="w-28" />
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-md bg-[#0D1424] border border-slate-800 rounded-xl p-7">
          <div className="flex items-center gap-2 text-xs text-blue-400 font-medium">
            <ShieldCheck className="w-4 h-4" />
            JWT Role-Based Access Control
          </div>
          <h1 className="mt-2 font-display text-2xl font-bold text-slate-50">
            {mode === 'login'
              ? 'Sign in to AgentFence'
              : 'Create Security Account'}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {mode === 'login'
              ? 'Authenticate to manage AI agents, policies, approvals, and red-team simulations.'
              : 'Register a workspace operator account with role-based permissions.'}
          </p>

          {/* Mode Toggle */}
          <div className="mt-6 grid grid-cols-2 gap-1 p-1 rounded-lg bg-[#060B17] border border-slate-800">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'login'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'register'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Register
            </button>
          </div>

          <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
            {mode === 'register' && (
              <div>
                <label
                  htmlFor="auth-name"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Full Name
                </label>
                <input
                  id="auth-name"
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Jordan Rivera"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-[#060B17] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>
            )}

            <div>
              <label
                htmlFor="auth-email"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Email Address
              </label>
              <input
                id="auth-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@company.com"
                autoComplete="email"
                className="w-full px-3.5 py-2.5 rounded-lg bg-[#060B17] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>

            <div>
              <label
                htmlFor="auth-password"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Password
              </label>
              <input
                id="auth-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                className="w-full px-3.5 py-2.5 rounded-lg bg-[#060B17] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>

            {mode === 'register' && (
              <div className="px-3.5 py-2.5 rounded-lg bg-[#060B17] border border-slate-800 text-xs text-slate-400">
                New public accounts are provisioned with read-only{' '}
                <span className="font-mono text-slate-200">VIEWER</span>{' '}
                permissions. Administrator roles are granted only by a{' '}
                <span className="font-mono text-slate-200">SUPER_ADMIN</span>.
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="p-3 rounded-lg bg-red-950/60 border border-red-800/80 text-xs text-red-200"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-semibold transition-colors"
            >
              {submitting
                ? 'Authenticating…'
                : mode === 'login'
                ? 'Sign In to Security Console'
                : 'Create Account & Launch Console'}
            </button>
          </form>

          {/* Development-only Demonstration Credentials Helper (zero credentials in frontend bundle) */}
          {import.meta.env.DEV && devDemoAccounts.length > 0 && (
            <div className="mt-6 pt-5 border-t border-slate-800">
              <p className="text-xs font-medium text-slate-400 flex items-center gap-1.5 mb-3">
                <KeyRound className="w-3.5 h-3.5 text-blue-400" />
                Seeded Demonstration Accounts (Dev Only)
              </p>
              <div className="grid grid-cols-2 gap-2.5">
                {devDemoAccounts.map((acct) => (
                  <button
                    key={acct.kind}
                    type="button"
                    onClick={() => fillDemoAccount(acct)}
                    className={`p-2.5 rounded-lg bg-[#060B17] border border-slate-800 ${
                      acct.kind === 'admin'
                        ? 'hover:border-blue-500/60'
                        : 'hover:border-indigo-500/60'
                    } text-left transition-colors`}
                  >
                    <p className="text-xs font-semibold text-slate-100">
                      {acct.label}
                    </p>
                    <p className="text-[11px] font-mono text-slate-400 truncate mt-0.5">
                      {acct.email}
                    </p>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
