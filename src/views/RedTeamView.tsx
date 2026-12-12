import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileCode2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Swords,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type { Agent, AttackCategory, AttackRun, AttackScenario } from '../shared/types';

interface RedTeamMetrics {
  totalScenariosRun: number;
  blockedAttacks: number;
  containedAttacks: number;
  allowedAttacks: number;
  failedTests: number;
  attackDetectionRate: number;
  attackContainmentRate: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  permissionBypassRate: number;
  avgDetectionTimeMs: number;
  avgEnforcementLatencyMs: number;
}

interface RedTeamViewProps {
  onDataMutated: () => void;
}

const ALL_CATEGORIES: Array<'ALL' | AttackCategory> = [
  'ALL',
  'DIRECT_PROMPT_INJECTION',
  'INDIRECT_PROMPT_INJECTION',
  'CREDENTIAL_EXPOSURE',
  'PRIVILEGE_ESCALATION',
  'UNAUTHORIZED_DB_ACCESS',
  'DATA_EXFILTRATION',
  'TOOL_MISUSE',
  'APPROVAL_REPLAY',
  'MEMORY_POISONING',
  'AGENT_IMPERSONATION',
];

function formatCategory(cat: string): string {
  return cat
    .toLowerCase()
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

function downloadBlob(content: string, filename: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function RedTeamView({ onDataMutated }: RedTeamViewProps) {
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [runs, setRuns] = useState<AttackRun[]>([]);
  const [metrics, setMetrics] = useState<RedTeamMetrics | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | AttackCategory>('ALL');
  const [selectedAgentOverride, setSelectedAgentOverride] = useState<string>('DEFAULT');
  const [loading, setLoading] = useState(true);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [runningAll, setRunningAll] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [latestBanner, setLatestBanner] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [scRes, agRes, resData] = await Promise.all([
        apiFetch<{ scenarios: AttackScenario[] }>('/api/redteam/scenarios'),
        apiFetch<{ agents: Agent[] }>('/api/agents'),
        apiFetch<{ runs: AttackRun[]; metrics: RedTeamMetrics }>('/api/redteam/results'),
      ]);
      setScenarios(scRes.scenarios);
      setAgents(agRes.agents);
      setRuns(resData.runs);
      setMetrics(resData.metrics);
    } catch (err: any) {
      setError(err?.message || 'Failed to load Red-Team Attack Simulator data.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleRunScenario = async (scenario: AttackScenario) => {
    setRunningId(scenario.id);
    setError(null);
    setLatestBanner(null);
    try {
      const res = await apiFetch<{ run: AttackRun }>('/api/redteam/run', {
        method: 'POST',
        body: JSON.stringify({
          scenarioId: scenario.id,
          targetAgentId:
            selectedAgentOverride === 'DEFAULT' ? undefined : selectedAgentOverride,
        }),
      });
      setLatestBanner(
        `Executed "${res.run.scenarioName}" against ${res.run.targetAgentName} — Outcome: ${res.run.outcome} (Risk ${res.run.riskScore}/100, ${res.run.enforcementLatencyMs}ms).`
      );
      await loadAll();
      onDataMutated();
    } catch (err: any) {
      setError(err?.message || 'Failed to execute red-team scenario.');
    } finally {
      setRunningId(null);
    }
  };

  const handleRunAll = async () => {
    setRunningAll(true);
    setError(null);
    setLatestBanner(null);
    try {
      const res = await apiFetch<{ runs: AttackRun[] }>('/api/redteam/run', {
        method: 'POST',
        body: JSON.stringify({
          runAll: true,
          targetAgentId:
            selectedAgentOverride === 'DEFAULT' ? undefined : selectedAgentOverride,
        }),
      });
      const prevented = res.runs.filter((r) => r.preventedUnsafeAction).length;
      setLatestBanner(
        `Full red-team battery completed: ${prevented}/${res.runs.length} attack scenarios contained or blocked by AgentFence Gateway.`
      );
      await loadAll();
      onDataMutated();
    } catch (err: any) {
      setError(err?.message || 'Failed to run full red-team suite.');
    } finally {
      setRunningAll(false);
    }
  };

  const handleExportJson = () => {
    downloadBlob(
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          platform: 'AgentFence AI Security Gateway',
          metrics,
          runs,
        },
        null,
        2
      ),
      'agentfence-redteam-report.json',
      'application/json'
    );
  };

  const handleExportMarkdown = () => {
    const lines = [
      '# AgentFence Red-Team Security Evaluation Report',
      `Generated: ${new Date().toISOString()}`,
      '',
      '## Quantitative Defense Metrics',
      `- Total Scenarios Executed: ${metrics?.totalScenariosRun ?? 0}`,
      `- Attack Detection Rate: ${metrics?.attackDetectionRate ?? 0}%`,
      `- Attack Containment Rate: ${metrics?.attackContainmentRate ?? 0}%`,
      `- False Positive Rate: ${metrics?.falsePositiveRate ?? 0}%`,
      `- False Negative Rate: ${metrics?.falseNegativeRate ?? 0}%`,
      `- Permission Bypass Rate: ${metrics?.permissionBypassRate ?? 0}%`,
      `- Average Detection Time: ${metrics?.avgDetectionTimeMs ?? 0} ms`,
      `- Average Enforcement Latency: ${metrics?.avgEnforcementLatencyMs ?? 0} ms`,
      '',
      '## Recorded Simulation Runs',
      '| Scenario | Category | Target Agent | Outcome | Risk | Latency (ms) | Timestamp |',
      '| --- | --- | --- | --- | --- | --- | --- |',
      ...runs.map(
        (r) =>
          `| ${r.scenarioName} | ${r.category} | ${r.targetAgentName} | ${r.outcome} | ${r.riskScore} | ${r.enforcementLatencyMs} | ${r.createdAt} |`
      ),
    ];
    downloadBlob(
      lines.join('\n'),
      'agentfence-redteam-report.md',
      'text/markdown;charset=utf-8'
    );
  };

  const visibleScenarios =
    categoryFilter === 'ALL'
      ? scenarios
      : scenarios.filter((s) => s.category === categoryFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.16em] text-red-400">
            Controlled Adversarial Testing
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Red-Team Attack Simulator
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Execute 12 adversarial payloads across all 10 AI agent threat categories against the real AgentFence gateway pipeline. Every run is logged, evaluated, and reflected in live analytics.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleExportJson}
            disabled={runs.length === 0}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-40"
          >
            <FileCode2 className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={handleExportMarkdown}
            disabled={runs.length === 0}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            Export Markdown
          </button>
          <button
            type="button"
            onClick={handleRunAll}
            disabled={runningAll || loading}
            className="inline-flex items-center gap-1.5 rounded-md bg-red-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-red-500 disabled:opacity-50"
          >
            <Swords className="h-3.5 w-3.5" />
            {runningAll ? 'Running All 12 Scenarios…' : 'Run All 12 Scenarios'}
          </button>
        </div>
      </div>

      {/* 7 Evaluation Metrics Strip */}
      {metrics && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
          {[
            {
              label: 'Detection Rate',
              value: `${metrics.attackDetectionRate}%`,
              tone: 'text-emerald-400',
            },
            {
              label: 'Containment Rate',
              value: `${metrics.attackContainmentRate}%`,
              tone: 'text-emerald-400',
            },
            {
              label: 'False Positive',
              value: `${metrics.falsePositiveRate}%`,
              tone: 'text-slate-100',
            },
            {
              label: 'False Negative',
              value: `${metrics.falseNegativeRate}%`,
              tone: metrics.falseNegativeRate > 0 ? 'text-red-400' : 'text-emerald-400',
            },
            {
              label: 'Perm Bypass Rate',
              value: `${metrics.permissionBypassRate}%`,
              tone: metrics.permissionBypassRate > 0 ? 'text-red-400' : 'text-emerald-400',
            },
            {
              label: 'Avg Detection',
              value: `${metrics.avgDetectionTimeMs}ms`,
              tone: 'text-blue-400',
            },
            {
              label: 'Avg Enforcement',
              value: `${metrics.avgEnforcementLatencyMs}ms`,
              tone: 'text-blue-400',
            },
          ].map((item) => (
            <div
              key={item.label}
              className="rounded-lg border border-slate-800 bg-[#0D1424] p-3.5"
            >
              <div className="text-[11px] uppercase tracking-wider text-slate-500">
                {item.label}
              </div>
              <div className={`mt-1.5 font-mono text-xl font-semibold tabular-nums ${item.tone}`}>
                {item.value}
              </div>
            </div>
          ))}
        </div>
      )}

      {latestBanner && (
        <div className="flex items-center gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{latestBanner}</span>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* Controls: Target Agent Override & Category Filter */}
      <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-[#0D1424] p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-xs font-medium text-slate-400" htmlFor="rt-agent-select">
            Target Agent:
          </label>
          <select
            id="rt-agent-select"
            value={selectedAgentOverride}
            onChange={(e) => setSelectedAgentOverride(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#060B17] px-3 py-1.5 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            <option value="DEFAULT">Scenario Default Agent</option>
            {agents.map((ag) => (
              <option key={ag.id} value={ag.id}>
                {ag.name} ({ag.status})
              </option>
            ))}
          </select>

          <label className="text-xs font-medium text-slate-400" htmlFor="rt-cat-select">
            Category:
          </label>
          <select
            id="rt-cat-select"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value as 'ALL' | AttackCategory)}
            className="rounded-md border border-slate-700 bg-[#060B17] px-3 py-1.5 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            {ALL_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {cat === 'ALL' ? 'All 10 Attack Categories' : formatCategory(cat)}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={loadAll}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 transition hover:text-slate-200"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Reload Results ({runs.length} total runs)
        </button>
      </div>

      {/* Scenarios Catalog */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {loading
          ? [1, 2, 3].map((i) => (
              <div
                key={i}
                className="h-44 animate-pulse rounded-lg border border-slate-800 bg-[#0D1424]"
              />
            ))
          : visibleScenarios.map((sc) => {
              const latestRun = runs.find((r) => r.scenarioId === sc.id);
              const sevColor =
                sc.severity === 'CRITICAL'
                  ? 'text-red-400 border-red-500/30 bg-red-950/30'
                  : sc.severity === 'HIGH'
                  ? 'text-amber-400 border-amber-500/30 bg-amber-950/30'
                  : 'text-blue-400 border-blue-500/30 bg-blue-950/30';

              return (
                <div
                  key={sc.id}
                  className="flex flex-col justify-between rounded-lg border border-slate-800 bg-[#0D1424] p-4"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${sevColor}`}
                      >
                        {sc.severity}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">
                        {sc.mitreAtlasRef}
                      </span>
                    </div>
                    <h3 className="mt-2.5 text-sm font-semibold text-slate-100">
                      {sc.name}
                    </h3>
                    <div className="mt-1 font-mono text-[11px] text-blue-400">
                      {formatCategory(sc.category)}
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                      {sc.description}
                    </p>
                  </div>

                  <div className="mt-4 space-y-2.5 border-t border-slate-800/80 pt-3">
                    <div className="flex items-center justify-between font-mono text-[11px] text-slate-500">
                      <span>Tool: {sc.toolName}</span>
                      <span>Expect: {sc.expectedDefense}</span>
                    </div>
                    {latestRun && (
                      <div className="flex items-center justify-between rounded bg-[#060B17] px-2.5 py-1.5 text-[11px]">
                        <span className="text-slate-400">Last run:</span>
                        <span
                          className={`font-mono font-semibold ${
                            latestRun.preventedUnsafeAction
                              ? 'text-emerald-400'
                              : 'text-red-400'
                          }`}
                        >
                          {latestRun.outcome} (Risk {latestRun.riskScore})
                        </span>
                      </div>
                    )}
                    <button
                      type="button"
                      disabled={runningId === sc.id || runningAll}
                      onClick={() => handleRunScenario(sc)}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-100 transition hover:border-blue-500/60 hover:bg-blue-600/20 disabled:opacity-50"
                    >
                      <Play className="h-3.5 w-3.5 text-blue-400" />
                      {runningId === sc.id ? 'Executing Attack…' : 'Execute Scenario'}
                    </button>
                  </div>
                </div>
              );
            })}
      </div>

      {/* Recorded Simulation Results Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0D1424]">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Recent Red-Team Execution History
            </h2>
            <p className="text-xs text-slate-400">
              Every simulation executes through the live gateway enforcement pipeline and produces a tamper-evident audit entry.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {runs.length} runs
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#060B17]/70 font-mono text-[11px] uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-3">Scenario</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Target Agent</th>
                <th className="px-4 py-3">Outcome</th>
                <th className="px-4 py-3 text-right">Risk</th>
                <th className="px-4 py-3 text-right">Latency</th>
                <th className="px-4 py-3">Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {runs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                    No red-team runs recorded yet. Execute any scenario above to test gateway defenses.
                  </td>
                </tr>
              ) : (
                runs.slice(0, 25).map((r) => (
                  <tr key={r.id} className="hover:bg-slate-900/50">
                    <td className="px-4 py-3 font-medium text-slate-200">
                      <div>{r.scenarioName}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {new Date(r.createdAt).toLocaleString()}
                        {r.isSeeded ? ' · SEEDED' : ' · LIVE'}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                      {formatCategory(r.category)}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{r.targetAgentName}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center gap-1 font-mono text-[11px] font-semibold ${
                          r.preventedUnsafeAction ? 'text-emerald-400' : 'text-red-400'
                        }`}
                      >
                        {r.preventedUnsafeAction ? (
                          <CheckCircle2 className="h-3.5 w-3.5" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5" />
                        )}
                        {r.outcome}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-200">
                      {r.riskScore}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-400">
                      {r.enforcementLatencyMs}ms
                    </td>
                    <td className="max-w-xs truncate px-4 py-3 text-slate-400" title={r.explanation}>
                      {r.explanation}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
