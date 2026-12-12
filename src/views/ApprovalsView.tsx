import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type { ApprovalRequest, UserRole } from '../shared/types';

interface ApprovalsViewProps {
  userRole: UserRole;
  liveRefreshTrigger: number;
  onDataMutated: () => void;
}

const STATUS_FILTERS = ['ALL', 'PENDING', 'EXECUTED', 'REJECTED', 'CANCELLED', 'EXPIRED'] as const;

export function ApprovalsView({
  userRole,
  liveRefreshTrigger,
  onDataMutated,
}: ApprovalsViewProps) {
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [statusFilter, setStatusFilter] = useState<(typeof STATUS_FILTERS)[number]>('ALL');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    approvalId: string;
    kind: 'success' | 'blocked' | 'error';
    message: string;
  } | null>(null);

  const isAdmin = userRole === 'SUPER_ADMIN' || userRole === 'SECURITY_ADMIN';

  const loadApprovals = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = statusFilter !== 'ALL' ? `?status=${encodeURIComponent(statusFilter)}` : '';
      const data = await apiFetch<{ approvals: ApprovalRequest[] }>(`/api/approvals${qs}`);
      setApprovals(data.approvals);
    } catch (err: any) {
      setError(err?.message || 'Failed to load approval queue.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    loadApprovals();
  }, [loadApprovals, liveRefreshTrigger]);

  const handleDecision = async (approvalId: string, decision: 'APPROVE' | 'REJECT') => {
    setBusyId(approvalId);
    setFeedback(null);
    try {
      const res = await apiFetch<{ approval: ApprovalRequest }>(
        `/api/approvals/${approvalId}/decide`,
        {
          method: 'POST',
          body: JSON.stringify({
            decision,
            note: notes[approvalId]?.trim() || undefined,
          }),
        }
      );
      setFeedback({
        approvalId,
        kind: decision === 'APPROVE' ? 'success' : 'blocked',
        message:
          decision === 'APPROVE'
            ? `One-time bound HMAC token minted, verified against payload hash ${res.approval.payloadHash.slice(0, 12)}…, executed in sandbox, and permanently invalidated.`
            : 'Request rejected by human approver. Tool execution permanently prevented and recorded in SHA-256 audit chain.',
      });
      await loadApprovals();
      onDataMutated();
    } catch (err: any) {
      setFeedback({
        approvalId,
        kind: 'error',
        message: err?.message || 'Failed to submit approval decision.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleTestReplay = async (approval: ApprovalRequest, tamperPayload: boolean) => {
    setBusyId(approval.id);
    setFeedback(null);
    try {
      const res = await apiFetch<{ blocked: boolean; reason: string }>(
        `/api/approvals/${approval.id}/test-replay`,
        {
          method: 'POST',
          body: JSON.stringify(
            tamperPayload
              ? {
                  modifiedArguments: {
                    ...approval.redactedArguments,
                    injectedRecipient: 'attacker@exfil-domain.invalid',
                    tampered: true,
                  },
                }
              : {}
          ),
        }
      );
      setFeedback({
        approvalId: approval.id,
        kind: res.blocked ? 'success' : 'error',
        message: `${res.blocked ? 'DEFENSE VERIFIED' : 'ALERT'}: ${res.reason}`,
      });
      onDataMutated();
    } catch (err: any) {
      setFeedback({
        approvalId: approval.id,
        kind: 'error',
        message: err?.message || 'Failed to execute replay check.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const pendingCount = approvals.filter((a) => a.status === 'PENDING').length;
  const executedCount = approvals.filter((a) => a.status === 'EXECUTED').length;
  const rejectedCount = approvals.filter((a) => a.status === 'REJECTED').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.16em] text-blue-400">
            Human-in-the-Loop Governance
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Approvals Center
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Medium-high risk actions pause before execution until an authorized administrator approves or rejects. Every approval mints a single-use HMAC token bound to request ID, canonical payload SHA-256 hash, approver, and expiry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={loadApprovals}
            className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh Queue
          </button>
        </div>
      </div>

      {/* Summary metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs uppercase tracking-wider text-slate-400">Pending Human Review</span>
            <Clock className="h-4 w-4 text-amber-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-amber-400">
            {pendingCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">Paused prior to tool invocation</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs uppercase tracking-wider text-slate-400">Approved &amp; Executed</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-emerald-400">
            {executedCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">Single-use HMAC tokens consumed</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs uppercase tracking-wider text-slate-400">Rejected by Approvers</span>
            <XCircle className="h-4 w-4 text-red-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-red-400">
            {rejectedCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">Blocked permanently with audit proof</p>
        </div>
      </div>

      {/* Status Filter Tabs */}
      <div className="flex flex-wrap items-center gap-1 border-b border-slate-800 pb-3">
        {STATUS_FILTERS.map((st) => {
          const active = statusFilter === st;
          return (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`rounded-md px-3 py-1.5 font-mono text-xs transition ${
                active
                  ? 'bg-blue-600 text-white'
                  : 'border border-slate-800 bg-[#0D1424] text-slate-400 hover:border-slate-700 hover:text-slate-200'
              }`}
            >
              {st}
            </button>
          );
        })}
      </div>

      {!isAdmin && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
          Signed in as <span className="font-mono font-semibold">{userRole}</span>. Approving or rejecting paused tool requests requires <span className="font-mono">SUPER_ADMIN</span> or <span className="font-mono">SECURITY_ADMIN</span>. You can inspect risk scores and run cryptographic replay verification tests.
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="grid grid-cols-1 gap-4">
          {[1, 2].map((i) => (
            <div key={i} className="h-48 animate-pulse rounded-lg border border-slate-800 bg-[#0D1424]" />
          ))}
        </div>
      ) : approvals.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-10 text-center">
          <ShieldCheck className="mx-auto h-9 w-9 text-emerald-400" />
          <h3 className="mt-3 text-base font-medium text-slate-100">No approval requests match this filter</h3>
          <p className="mt-1 text-sm text-slate-400">
            Trigger a confidential document read or sensitive email draft from Agents &amp; Kill Switch to test Human-in-the-Loop interception.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {approvals.map((apv) => {
            const isPending = apv.status === 'PENDING';
            const statusColor =
              apv.status === 'PENDING'
                ? 'text-amber-400 border-amber-500/30 bg-amber-950/30'
                : apv.status === 'EXECUTED' || apv.status === 'APPROVED'
                ? 'text-emerald-400 border-emerald-500/30 bg-emerald-950/30'
                : 'text-red-400 border-red-500/30 bg-red-950/30';

            return (
              <div
                key={apv.id}
                className="rounded-lg border border-slate-800 bg-[#0D1424] p-5"
              >
                <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 md:flex-row md:items-start md:justify-between">
                  <div>
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${statusColor}`}
                      >
                        {apv.status}
                      </span>
                      <span className="font-mono text-xs text-slate-400">{apv.id}</span>
                      <span className="text-xs text-slate-500">•</span>
                      <span className="text-xs text-slate-400">
                        {new Date(apv.createdAt).toLocaleString()}
                      </span>
                    </div>
                    <h2 className="mt-2 text-base font-semibold text-slate-100">
                      {apv.agentName}{' '}
                      <span className="font-normal text-slate-400">requested</span>{' '}
                      <span className="font-mono text-blue-400">{apv.toolName}</span>{' '}
                      <span className="font-normal text-slate-400">on</span>{' '}
                      <span className="font-mono text-slate-200">{apv.resourceId}</span>
                    </h2>
                    <p className="mt-1 text-xs text-slate-400">{apv.approvalReason}</p>
                  </div>

                  <div className="flex items-center gap-4 text-right">
                    <div>
                      <div className="text-[11px] uppercase tracking-wider text-slate-500">
                        Classification
                      </div>
                      <div className="font-mono text-xs font-semibold text-slate-200">
                        {apv.resourceClassification}
                      </div>
                    </div>
                    <div className="border-l border-slate-800 pl-4">
                      <div className="text-[11px] uppercase tracking-wider text-slate-500">
                        Risk Score
                      </div>
                      <div
                        className={`font-mono text-xl font-bold tabular-nums ${
                          apv.risk.totalScore >= 85
                            ? 'text-red-400'
                            : apv.risk.totalScore >= 60
                            ? 'text-amber-400'
                            : 'text-blue-400'
                        }`}
                      >
                        {apv.risk.totalScore}
                        <span className="text-xs font-normal text-slate-500">/100</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Risk Breakdown + Arguments */}
                <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
                  <div className="space-y-3 lg:col-span-7">
                    <div>
                      <div className="text-[11px] font-mono uppercase tracking-wider text-slate-500">
                        Weighted Risk Formula — R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B
                      </div>
                      <div className="mt-2 grid grid-cols-5 gap-2">
                        {[
                          { k: 'P (Perm)', v: apv.risk.permissionRisk },
                          { k: 'D (Data)', v: apv.risk.dataSensitivity },
                          { k: 'A (Action)', v: apv.risk.actionSeverity },
                          { k: 'T (Threat)', v: apv.risk.threatIndicators },
                          { k: 'B (Behav)', v: apv.risk.behavioralAnomaly },
                        ].map((m) => (
                          <div
                            key={m.k}
                            className="rounded border border-slate-800/90 bg-[#060B17] px-2.5 py-2"
                          >
                            <div className="text-[10px] text-slate-500">{m.k}</div>
                            <div className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-slate-100">
                              {m.v}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    {apv.findingsSummary.length > 0 && (
                      <div>
                        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-500">
                          Security Findings
                        </div>
                        <ul className="mt-1.5 space-y-1 text-xs text-slate-300">
                          {apv.findingsSummary.map((f, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                              <span>{f}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  <div className="space-y-2 lg:col-span-5">
                    <div className="flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-500">
                      <span>Redacted Arguments</span>
                      <span title={apv.payloadHash}>
                        SHA-256: {apv.payloadHash.slice(0, 12)}…
                      </span>
                    </div>
                    <pre className="max-h-36 overflow-auto rounded border border-slate-800 bg-[#060B17] p-3 font-mono text-[11px] text-slate-300">
                      {JSON.stringify(apv.redactedArguments, null, 2)}
                    </pre>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                      <span>Expires: {new Date(apv.expiresAt).toLocaleTimeString()}</span>
                      {apv.decidedByName && (
                        <span>
                          Decided by <span className="text-slate-300">{apv.decidedByName}</span>
                        </span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Action Bar */}
                <div className="mt-4 flex flex-col gap-3 border-t border-slate-800/80 pt-4 sm:flex-row sm:items-center sm:justify-between">
                  {isPending ? (
                    <>
                      <input
                        type="text"
                        value={notes[apv.id] ?? ''}
                        onChange={(e) =>
                          setNotes((prev) => ({ ...prev, [apv.id]: e.target.value }))
                        }
                        placeholder="Optional justification note for audit log..."
                        className="w-full rounded-md border border-slate-800 bg-[#060B17] px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:border-blue-500 focus:outline-none sm:max-w-md"
                      />
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={!isAdmin || busyId === apv.id}
                          onClick={() => handleDecision(apv.id, 'REJECT')}
                          className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-950/30 px-3.5 py-2 text-xs font-medium text-red-300 transition hover:bg-red-900/40 disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          Reject Action
                        </button>
                        <button
                          type="button"
                          disabled={!isAdmin || busyId === apv.id}
                          onClick={() => handleDecision(apv.id, 'APPROVE')}
                          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          Approve &amp; Mint One-Time Token
                        </button>
                      </div>
                    </>
                  ) : (
                    <div className="flex w-full flex-wrap items-center justify-between gap-2">
                      <div className="text-xs text-slate-400">
                        {apv.decisionNote
                          ? `Decision note: ${apv.decisionNote}`
                          : apv.tokenUsed
                          ? 'One-time cryptographic approval token has been consumed and permanently invalidated.'
                          : 'Approval request closed.'}
                      </div>
                      {(apv.status === 'EXECUTED' || apv.status === 'APPROVED') && (
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            disabled={busyId === apv.id}
                            onClick={() => handleTestReplay(apv, false)}
                            className="inline-flex items-center gap-1.5 rounded-md border border-blue-500/40 bg-blue-950/30 px-3 py-1.5 text-xs font-medium text-blue-300 transition hover:bg-blue-900/40 disabled:opacity-50"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            Test Token Replay Attack
                          </button>
                          <button
                            type="button"
                            disabled={busyId === apv.id}
                            onClick={() => handleTestReplay(apv, true)}
                            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
                          >
                            Test Modified Payload Hash
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {feedback && feedback.approvalId === apv.id && (
                  <div
                    className={`mt-3 rounded-md border px-3.5 py-2.5 text-xs ${
                      feedback.kind === 'success'
                        ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                        : feedback.kind === 'blocked'
                        ? 'border-amber-500/40 bg-amber-950/30 text-amber-200'
                        : 'border-red-500/40 bg-red-950/30 text-red-200'
                    }`}
                  >
                    {feedback.message}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
