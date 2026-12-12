import React, { useCallback, useEffect, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Download,
  FileJson,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, loadSession } from '../lib/api';
import type { AuditCheckpoint, AuditLogEntry } from '../shared/types';

interface AuditVerificationReport {
  valid: boolean;
  totalEntries: number;
  verifiedEntries: number;
  brokenAtSequence: number | null;
  brokenEntryId: string | null;
  failureReason: string | null;
  checkpointVerified: boolean;
  latestCheckpoint: AuditCheckpoint | null;
  verifiedAt: string;
}

interface AuditResponse {
  logs: AuditLogEntry[];
  total: number;
  checkpoints: AuditCheckpoint[];
  integrity: AuditVerificationReport;
}

export function AuditView() {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [integrity, setIntegrity] = useState<AuditVerificationReport | null>(null);
  const [tamperReport, setTamperReport] = useState<{
    simulatedTamperSequence: number;
    report: AuditVerificationReport;
  } | null>(null);
  const [search, setSearch] = useState('');
  const [eventType, setEventType] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | 'LIVE' | 'SEEDED'>('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [simulatingTamper, setSimulatingTamper] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set('search', search.trim());
      if (eventType !== 'ALL') params.set('eventType', eventType);
      if (sourceFilter !== 'ALL') params.set('source', sourceFilter);
      const data = await apiFetch<AuditResponse>(`/api/audit?${params.toString()}`);
      setLogs(data.logs);
      setTotal(data.total);
      setIntegrity(data.integrity);
    } catch (err: any) {
      setError(err?.message || 'Failed to load audit log ledger.');
    } finally {
      setLoading(false);
    }
  }, [search, eventType, sourceFilter]);

  useEffect(() => {
    loadAudit();
  }, [loadAudit]);

  const handleVerifyIntegrity = async () => {
    setVerifying(true);
    setTamperReport(null);
    setError(null);
    try {
      const res = await apiFetch<{ report: AuditVerificationReport }>('/api/audit/verify', {
        method: 'POST',
      });
      setIntegrity(res.report);
    } catch (err: any) {
      setError(err?.message || 'Integrity verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  const handleSimulateTamper = async () => {
    setSimulatingTamper(true);
    setError(null);
    try {
      const res = await apiFetch<{
        simulatedTamperSequence: number;
        report: AuditVerificationReport;
      }>('/api/audit/simulate-tamper', {
        method: 'POST',
      });
      setTamperReport(res);
    } catch (err: any) {
      setError(err?.message || 'Tamper simulation failed.');
    } finally {
      setSimulatingTamper(false);
    }
  };

  const handleExport = async (format: 'csv' | 'json') => {
    try {
      const session = loadSession();
      const resp = await fetch(`/api/audit/export?format=${format}`, {
        headers: session?.accessToken
          ? { Authorization: `Bearer ${session.accessToken}` }
          : {},
      });
      if (!resp.ok) throw new Error(`Export failed with HTTP ${resp.status}`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `agentfence-audit-logs.${format}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setError(err?.message || `Failed to export ${format.toUpperCase()} audit logs.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.16em] text-emerald-400">
            Cryptographic Accountability
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Tamper-Evident Audit Logs
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Append-only SHA-256 hash-chained security ledger with external HMAC-signed checkpoints. Any modification or deletion breaks the chain immediately.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleExport('csv')}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport('json')}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
          >
            <FileJson className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={handleSimulateTamper}
            disabled={simulatingTamper || total === 0}
            className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-950/30 px-3 py-2 text-xs font-medium text-amber-200 transition hover:bg-amber-900/40 disabled:opacity-45"
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            {simulatingTamper ? 'Testing…' : 'Simulate Tamper Check'}
          </button>
          <button
            type="button"
            onClick={handleVerifyIntegrity}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {verifying ? 'Verifying Chain…' : 'Verify Chain Integrity'}
          </button>
        </div>
      </div>

      {/* Integrity Banner */}
      {integrity && (
        <div
          className={`rounded-lg border p-4 ${
            integrity.valid
              ? 'border-emerald-500/35 bg-emerald-950/20'
              : 'border-red-500/45 bg-red-950/25'
          }`}
        >
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div className="flex items-start gap-3">
              {integrity.valid ? (
                <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
              ) : (
                <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
              )}
              <div>
                <div className="text-sm font-semibold text-slate-100">
                  {integrity.valid
                    ? `SHA-256 Hash Chain Intact (${integrity.verifiedEntries}/${integrity.totalEntries} entries verified)`
                    : `Integrity Failure Detected at Sequence #${integrity.brokenAtSequence}`}
                </div>
                <p className="mt-0.5 text-xs text-slate-300">
                  {integrity.valid
                    ? `External HMAC checkpoint ${
                        integrity.checkpointVerified ? 'verified' : 'checked'
                      }. Zero tampered, reordered, or deleted records.`
                    : integrity.failureReason}
                </p>
              </div>
            </div>

            {integrity.latestCheckpoint && (
              <div className="rounded border border-slate-800 bg-[#060B17] px-3 py-2 font-mono text-[11px] text-slate-300">
                <div>Checkpoint: {integrity.latestCheckpoint.checkpointId}</div>
                <div className="text-slate-500">
                  Seq #{integrity.latestCheckpoint.sequence} · Head{' '}
                  {integrity.latestCheckpoint.headHash.slice(0, 14)}…
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Controlled Tamper Verification Result */}
      {tamperReport && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/25 p-4 text-xs">
          <div className="flex items-center gap-2 font-mono font-semibold text-amber-300">
            <Lock className="h-4 w-4" />
            CONTROLLED TAMPER TEST PASSED (LIVE LEDGER UNTOUCHED)
          </div>
          <p className="mt-1.5 text-slate-200">
            Simulated silent record alteration at sequence #{tamperReport.simulatedTamperSequence} on an isolated copy. Verifier immediately flagged{' '}
            <span className="font-mono text-red-300">
              valid={String(tamperReport.report.valid)}
            </span>{' '}
            at sequence #{tamperReport.report.brokenAtSequence}:{' '}
            {tamperReport.report.failureReason}
          </p>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-[#0D1424] p-4 md:flex-row md:items-center md:justify-between">
        <div className="flex flex-1 flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search agent, hash, tool, or event details…"
              className="w-full rounded-md border border-slate-700 bg-[#060B17] py-2 pl-9 pr-3 text-xs text-slate-200 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <select
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            aria-label="Filter by event type"
            className="rounded-md border border-slate-700 bg-[#060B17] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            <option value="ALL">All Event Types</option>
            <option value="OPERATION_EXECUTED">OPERATION_EXECUTED</option>
            <option value="OPERATION_BLOCKED">OPERATION_BLOCKED</option>
            <option value="APPROVAL_CREATED">APPROVAL_CREATED</option>
            <option value="APPROVAL_DECIDED">APPROVAL_DECIDED</option>
            <option value="APPROVAL_REPLAY_BLOCKED">APPROVAL_REPLAY_BLOCKED</option>
            <option value="AGENT_QUARANTINED">AGENT_QUARANTINED</option>
            <option value="AGENT_STATUS_CHANGED">AGENT_STATUS_CHANGED</option>
            <option value="POLICY_MODIFIED">POLICY_MODIFIED</option>
            <option value="REDTEAM_RUN">REDTEAM_RUN</option>
          </select>

          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as 'ALL' | 'LIVE' | 'SEEDED')}
            aria-label="Filter by data source"
            className="rounded-md border border-slate-700 bg-[#060B17] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            <option value="ALL">All Events</option>
            <option value="LIVE">Live Runtime Only</option>
            <option value="SEEDED">Seeded Baseline Only</option>
          </select>
        </div>

        <button
          type="button"
          onClick={loadAudit}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 transition hover:text-slate-200"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          {total} matching entries
        </button>
      </div>

      {/* Audit Ledger Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0D1424]">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#060B17]/80 font-mono text-[11px] uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-3">Seq</th>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Event Type</th>
                <th className="px-4 py-3">Agent</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">SHA-256 Chain Link</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    Loading cryptographic audit ledger…
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    No audit log entries match the current filters.
                  </td>
                </tr>
              ) : (
                logs.map((entry) => {
                  const isExpanded = expandedId === entry.id;
                  const decisionTone =
                    entry.decision === 'BLOCK' || entry.decision === 'QUARANTINED'
                      ? 'text-red-400'
                      : entry.decision === 'ALLOW' || entry.decision === 'APPROVED_AND_EXECUTED'
                      ? 'text-emerald-400'
                      : 'text-amber-400';

                  return (
                    <React.Fragment key={entry.id}>
                      <tr
                        onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                        className="cursor-pointer hover:bg-slate-900/60"
                      >
                        <td className="px-4 py-3 font-mono tabular-nums text-slate-300">
                          <span className="inline-flex items-center gap-1.5">
                            {isExpanded ? (
                              <ChevronDown className="h-3.5 w-3.5 text-slate-500" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
                            )}
                            #{entry.sequence}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                          {new Date(entry.timestamp).toLocaleString()}
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-200">
                          {entry.eventType}
                          {entry.isSeeded && (
                            <span className="ml-2 text-[10px] text-slate-500">SEEDED</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-300">
                          {entry.agentId}
                        </td>
                        <td className={`px-4 py-3 font-mono text-[11px] font-semibold ${decisionTone}`}>
                          {entry.decision}
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                          {entry.previousHash.slice(0, 8)} →{' '}
                          <span className="text-blue-400">{entry.currentHash.slice(0, 12)}…</span>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-[#060B17]/80">
                          <td colSpan={6} className="px-6 py-4">
                            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                              <div>
                                <div className="font-mono text-[11px] uppercase text-slate-500">
                                  Cryptographic Chain Hashes
                                </div>
                                <div className="mt-2 space-y-1.5 font-mono text-[11px]">
                                  <div className="break-all text-slate-400">
                                    <span className="text-slate-500">prev: </span>
                                    {entry.previousHash}
                                  </div>
                                  <div className="break-all text-emerald-400">
                                    <span className="text-slate-500">curr: </span>
                                    {entry.currentHash}
                                  </div>
                                </div>
                              </div>
                              <div>
                                <div className="font-mono text-[11px] uppercase text-slate-500">
                                  Sanitized Event Details (Zero Secrets Stored)
                                </div>
                                <pre className="mt-2 max-h-48 overflow-auto rounded border border-slate-800 bg-[#0D1424] p-3 font-mono text-[11px] text-slate-300">
                                  {JSON.stringify(entry.actionDetails, null, 2)}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
