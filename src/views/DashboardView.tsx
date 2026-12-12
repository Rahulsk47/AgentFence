import React, { useCallback, useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Database,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Clock,
  Trash2,
  ArrowUpRight,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type { ActionRequest, ApprovalRequest, Incident, UserRole } from '../shared/types';

interface OverviewResponse {
  kpis: {
    totalAgents: number;
    activeAgents: number;
    totalInterceptedActions: number;
    allowedActions: number;
    blockedActions: number;
    requiringApprovalActions: number;
    pendingApprovals: number;
    activeIncidents: number;
    totalIncidents: number;
    totalSimulatedAttacks: number;
    attackContainmentRate: number;
    avgGatewayLatencyMs: number;
  };
  charts: {
    activityOverTime: Array<{
      label: string;
      allowed: number;
      blocked: number;
      approval: number;
    }>;
    allowedVsBlocked: Array<{ name: string; count: number }>;
    attackCategoryDistribution: Array<{ category: string; count: number }>;
    riskScoreDistribution: Array<{ band: string; count: number }>;
  };
  agentRanking: Array<{
    agentId: string;
    agentName: string;
    status: string;
    total: number;
    allowed: number;
    blocked: number;
    avgRisk: number;
  }>;
  recentIncidents: Incident[];
  pendingApprovalList: ApprovalRequest[];
  recentEvents: ActionRequest[];
}

interface DashboardViewProps {
  userRole: UserRole;
  onNavigate: (tab: string) => void;
  liveRefreshTrigger: number;
}

const RISK_BAR_COLORS = ['#10B981', '#F59E0B', '#F97316', '#EF4444'];
const DECISION_BAR_COLORS = ['#10B981', '#EF4444', '#F59E0B'];

export function DashboardView({
  userRole,
  onNavigate,
  liveRefreshTrigger,
}: DashboardViewProps) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [hoursFilter, setHoursFilter] = useState<string>('0');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | 'LIVE' | 'SEEDED'>('ALL');
  const [busyAdminOp, setBusyAdminOp] = useState(false);

  const isAdmin = userRole === 'SUPER_ADMIN' || userRole === 'SECURITY_ADMIN';

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (hoursFilter !== '0') params.set('hours', hoursFilter);
      if (sourceFilter !== 'ALL') params.set('source', sourceFilter);
      const res = await apiFetch<OverviewResponse>(
        `/api/analytics/overview?${params.toString()}`
      );
      setData(res);
    } catch (err: any) {
      setError(err?.message || 'Failed to load dashboard telemetry.');
    } finally {
      setLoading(false);
    }
  }, [hoursFilter, sourceFilter]);

  useEffect(() => {
    loadData();
  }, [loadData, liveRefreshTrigger]);

  const handleSeedDemo = async () => {
    setBusyAdminOp(true);
    try {
      await apiFetch('/api/admin/seed', { method: 'POST' });
      await loadData();
    } catch (err: any) {
      setError(err?.message || 'Failed to seed demonstration data.');
    } finally {
      setBusyAdminOp(false);
    }
  };

  const handleClearData = async () => {
    setBusyAdminOp(true);
    try {
      await apiFetch('/api/admin/clear', { method: 'POST' });
      await loadData();
    } catch (err: any) {
      setError(err?.message || 'Failed to clear operational records.');
    } finally {
      setBusyAdminOp(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="p-6 space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
          {Array.from({ length: 10 }).map((_, idx) => (
            <div
              key={idx}
              className="h-24 rounded-xl bg-[#0D1424] border border-slate-800 animate-pulse"
            />
          ))}
        </div>
        <div className="grid lg:grid-cols-2 gap-6">
          <div className="h-72 rounded-xl bg-[#0D1424] border border-slate-800 animate-pulse" />
          <div className="h-72 rounded-xl bg-[#0D1424] border border-slate-800 animate-pulse" />
        </div>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="p-6">
        <div
          role="alert"
          className="p-6 rounded-xl bg-red-950/40 border border-red-800/80 max-w-xl"
        >
          <p className="font-display font-semibold text-red-200">
            Unable to load security metrics
          </p>
          <p className="text-sm text-red-300/80 mt-1">{error}</p>
          <button
            type="button"
            onClick={loadData}
            className="mt-4 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold"
          >
            Retry Connection
          </button>
        </div>
      </div>
    );
  }

  const kpis = data!.kpis;
  const isEmpty =
    kpis.totalInterceptedActions === 0 && kpis.totalSimulatedAttacks === 0;

  return (
    <div className="space-y-6">
      {/* Header & Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-50">
            Security Operations Overview
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time gateway telemetry aggregated from verified backend records
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Source Filter Segmented Control */}
          <div
            role="group"
            aria-label="Filter telemetry source"
            className="inline-flex items-center p-1 rounded-lg bg-[#0D1424] border border-slate-800"
          >
            {(['ALL', 'LIVE', 'SEEDED'] as const).map((src) => (
              <button
                key={src}
                type="button"
                onClick={() => setSourceFilter(src)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  sourceFilter === src
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {src === 'ALL' ? 'All Events' : src === 'LIVE' ? 'Live Only' : 'Seeded'}
              </button>
            ))}
          </div>

          <select
            aria-label="Time range filter"
            value={hoursFilter}
            onChange={(e) => setHoursFilter(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#0D1424] border border-slate-800 text-xs text-slate-200 focus:outline-none focus:border-blue-500"
          >
            <option value="0">All Time</option>
            <option value="1">Last 1 Hour</option>
            <option value="6">Last 6 Hours</option>
            <option value="24">Last 24 Hours</option>
          </select>

          <button
            type="button"
            onClick={loadData}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0D1424] border border-slate-800 hover:border-slate-600 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>

          {isAdmin && (
            <>
              <button
                type="button"
                disabled={busyAdminOp}
                onClick={handleSeedDemo}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0D1424] border border-slate-800 hover:border-blue-500/60 text-xs font-medium text-blue-300 transition-colors whitespace-nowrap"
              >
                <Database className="w-3.5 h-3.5" />
                Seed Demo Data
              </button>
              <button
                type="button"
                disabled={busyAdminOp}
                onClick={handleClearData}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0D1424] border border-slate-800 hover:border-red-500/60 text-xs font-medium text-slate-400 hover:text-red-300 transition-colors whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear Events
              </button>
            </>
          )}
        </div>
      </div>

      {/* 10 Real Backend KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3.5">
        {[
          { label: 'Registered Agents', value: kpis.totalAgents, accent: 'text-slate-100' },
          { label: 'Active Agents', value: kpis.activeAgents, accent: 'text-emerald-400' },
          { label: 'Intercepted Actions', value: kpis.totalInterceptedActions, accent: 'text-blue-400' },
          { label: 'Allowed Actions', value: kpis.allowedActions, accent: 'text-emerald-400' },
          { label: 'Blocked Actions', value: kpis.blockedActions, accent: 'text-red-400' },
          { label: 'Pending Approvals', value: kpis.pendingApprovals, accent: 'text-amber-400' },
          { label: 'Active Incidents', value: kpis.activeIncidents, accent: 'text-red-400' },
          { label: 'Simulated Attacks', value: kpis.totalSimulatedAttacks, accent: 'text-indigo-400' },
          { label: 'Containment Rate', value: `${kpis.attackContainmentRate}%`, accent: 'text-emerald-400' },
          { label: 'Avg Gateway Latency', value: `${kpis.avgGatewayLatencyMs} ms`, accent: 'text-blue-400' },
        ].map((metric) => (
          <div
            key={metric.label}
            className="p-4 rounded-xl bg-[#0D1424] border border-slate-800"
          >
            <p className="text-xs text-slate-400 truncate">{metric.label}</p>
            <p
              className={`mt-1.5 text-2xl font-display font-bold font-mono tabular-nums ${metric.accent}`}
            >
              {metric.value}
            </p>
          </div>
        ))}
      </div>

      {isEmpty ? (
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-10 text-center">
          <ShieldCheck className="w-10 h-10 text-blue-400 mx-auto mb-3" />
          <h2 className="font-display text-lg font-semibold text-slate-100">
            No intercepted security events in this view
          </h2>
          <p className="text-sm text-slate-400 mt-1 max-w-lg mx-auto">
            Execute a live agent tool request, launch the Red-Team Attack
            Simulator, or seed the baseline demonstration dataset to populate
            charts and audit records.
          </p>
          <div className="mt-5 flex flex-wrap justify-center gap-3">
            {isAdmin && (
              <button
                type="button"
                onClick={handleSeedDemo}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
              >
                Seed Demonstration Dataset
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('redteam')}
              className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-200 text-xs font-semibold"
            >
              Open Red-Team Simulator
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* 4 Analytical Charts Row */}
          <div className="grid lg:grid-cols-2 gap-6">
            {/* 1. Security Activity Over Time */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-sm font-semibold text-slate-100">
                    Security Activity Over Time
                  </h2>
                  <p className="text-xs text-slate-400">
                    Hourly breakdown of allowed, blocked, and approval-gated actions
                  </p>
                </div>
              </div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data!.charts.activityOverTime}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B1222',
                        borderColor: '#334155',
                        fontSize: 12,
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="allowed"
                      stackId="1"
                      stroke="#10B981"
                      fill="#10B981"
                      fillOpacity={0.25}
                      name="Allowed"
                    />
                    <Area
                      type="monotone"
                      dataKey="approval"
                      stackId="1"
                      stroke="#F59E0B"
                      fill="#F59E0B"
                      fillOpacity={0.25}
                      name="Approval Required"
                    />
                    <Area
                      type="monotone"
                      dataKey="blocked"
                      stackId="1"
                      stroke="#EF4444"
                      fill="#EF4444"
                      fillOpacity={0.3}
                      name="Blocked"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 2. Allowed vs Blocked Operations */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Policy Enforcement Outcomes
                </h2>
                <p className="text-xs text-slate-400">
                  Allowed vs. Blocked vs. Human-in-the-Loop escalated actions
                </p>
              </div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data!.charts.allowedVsBlocked}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#64748B" fontSize={11} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B1222',
                        borderColor: '#334155',
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]} name="Actions">
                      {data!.charts.allowedVsBlocked.map((entry, idx) => (
                        <Cell
                          key={entry.name}
                          fill={DECISION_BAR_COLORS[idx % DECISION_BAR_COLORS.length]}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 3. Risk Score Distribution */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Risk Score Distribution
                </h2>
                <p className="text-xs text-slate-400">
                  Weighted formula R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B
                </p>
              </div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data!.charts.riskScoreDistribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="band" stroke="#64748B" fontSize={11} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B1222',
                        borderColor: '#334155',
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]} name="Operations">
                      {data!.charts.riskScoreDistribution.map((entry, idx) => (
                        <Cell
                          key={entry.band}
                          fill={RISK_BAR_COLORS[idx % RISK_BAR_COLORS.length]}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 4. Attack Category Distribution */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Threat &amp; Attack Category Distribution
                </h2>
                <p className="text-xs text-slate-400">
                  Detected prompt injections, DLP alerts, and simulated red-team categories
                </p>
              </div>
              {data!.charts.attackCategoryDistribution.length === 0 ? (
                <div className="h-56 flex items-center justify-center text-xs text-slate-500">
                  No threat detections recorded for current filter.
                </div>
              ) : (
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={data!.charts.attackCategoryDistribution.slice(0, 6)}
                      layout="vertical"
                      margin={{ left: 16 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis type="number" stroke="#64748B" fontSize={11} allowDecimals={false} />
                      <YAxis
                        type="category"
                        dataKey="category"
                        stroke="#94A3B8"
                        fontSize={10}
                        width={145}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0B1222',
                          borderColor: '#334155',
                          fontSize: 12,
                        }}
                      />
                      <Bar dataKey="count" fill="#6366F1" radius={[0, 4, 4, 0]} name="Detections" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Operational Queues & Rankings Row */}
          <div className="grid lg:grid-cols-3 gap-6">
            {/* 5. Agent Activity Ranking */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="flex items-center justify-between mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Agent Activity Ranking
                </h2>
                <button
                  type="button"
                  onClick={() => onNavigate('agents')}
                  className="inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300"
                >
                  Manage
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="divide-y divide-slate-800/80">
                {data!.agentRanking.map((ag) => (
                  <div
                    key={ag.agentId}
                    className="py-3 flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-medium text-slate-100 truncate">
                        {ag.agentName}
                      </p>
                      <p className="text-slate-400 mt-0.5">
                        {ag.status} · Avg Risk {ag.avgRisk}/100
                      </p>
                    </div>
                    <div className="text-right font-mono tabular-nums shrink-0">
                      <p className="text-slate-100 font-semibold">{ag.total} calls</p>
                      <p className="text-slate-400">
                        <span className="text-emerald-400">{ag.allowed} ok</span>
                        {' / '}
                        <span className="text-red-400">{ag.blocked} blk</span>
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* 6. Pending Human Approvals */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="flex items-center justify-between mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Pending Human Approvals
                </h2>
                <button
                  type="button"
                  onClick={() => onNavigate('approvals')}
                  className="inline-flex items-center gap-1 text-xs text-amber-400 hover:text-amber-300"
                >
                  Review Queue
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
              {data!.pendingApprovalList.length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">
                  No paused operations awaiting administrator approval.
                </p>
              ) : (
                <div className="divide-y divide-slate-800/80">
                  {data!.pendingApprovalList.map((apv) => (
                    <div key={apv.id} className="py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-100 truncate">
                          {apv.agentName} → <span className="font-mono text-amber-300">{apv.toolName}</span>
                        </span>
                        <span className="font-mono tabular-nums text-amber-400 shrink-0">
                          Risk {apv.risk.totalScore}
                        </span>
                      </div>
                      <p className="text-slate-400 mt-1 line-clamp-1">
                        {apv.resourceId} · {apv.resourceClassification}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* 7. Recent Security Incidents */}
            <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
              <div className="flex items-center justify-between mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Recent Security Incidents
                </h2>
                <button
                  type="button"
                  onClick={() => onNavigate('graph')}
                  className="inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300"
                >
                  Investigate
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
              {data!.recentIncidents.length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">
                  No incidents recorded in this time range.
                </p>
              ) : (
                <div className="divide-y divide-slate-800/80">
                  {data!.recentIncidents.map((inc) => (
                    <div key={inc.id} className="py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-100 truncate">
                          {inc.title}
                        </span>
                        <span
                          className={`font-mono shrink-0 ${
                            inc.severity === 'CRITICAL'
                              ? 'text-red-400'
                              : inc.severity === 'HIGH'
                              ? 'text-orange-400'
                              : 'text-amber-400'
                          }`}
                        >
                          {inc.severity}
                        </span>
                      </div>
                      <p className="text-slate-400 mt-0.5 truncate">
                        {inc.category} · {inc.status} {inc.isSeeded ? '· Seeded' : '· Live'}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* 8. Real-Time Intercepted Action Feed */}
          <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-100">
                  Real-Time Gateway Event Feed
                </h2>
                <p className="text-xs text-slate-400">
                  Latest intercepted tool invocations across all registered agents
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="text-xs text-blue-400 hover:text-blue-300"
              >
                Full Audit Trail
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Timestamp</th>
                    <th className="py-2.5 pr-4 font-medium">Agent</th>
                    <th className="py-2.5 pr-4 font-medium">Tool &amp; Resource</th>
                    <th className="py-2.5 pr-4 font-medium">Decision</th>
                    <th className="py-2.5 pr-4 font-medium text-right">Risk</th>
                    <th className="py-2.5 pr-4 font-medium text-right">Latency</th>
                    <th className="py-2.5 font-medium">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data!.recentEvents.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-900/50">
                      <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {new Date(ev.createdAt).toLocaleTimeString()}
                      </td>
                      <td className="py-2.5 pr-4 text-slate-100 font-medium whitespace-nowrap">
                        {ev.agentName}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-slate-300 whitespace-nowrap">
                        {ev.toolName} <span className="text-slate-500">/ {ev.resourceId}</span>
                      </td>
                      <td className="py-2.5 pr-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 font-medium ${
                            ev.decision === 'ALLOW'
                              ? 'text-emerald-400'
                              : ev.decision === 'BLOCK'
                              ? 'text-red-400'
                              : 'text-amber-400'
                          }`}
                        >
                          {ev.decision === 'ALLOW' ? (
                            <ShieldCheck className="w-3.5 h-3.5" />
                          ) : ev.decision === 'BLOCK' ? (
                            <ShieldAlert className="w-3.5 h-3.5" />
                          ) : (
                            <Clock className="w-3.5 h-3.5" />
                          )}
                          {ev.decision}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-200">
                        {ev.risk.totalScore}/100
                      </td>
                      <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-400">
                        {ev.latencyMs} ms
                      </td>
                      <td className="py-2.5 text-slate-400 whitespace-nowrap">
                        {ev.isSeeded ? 'Seeded Baseline' : 'Live Gateway'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
