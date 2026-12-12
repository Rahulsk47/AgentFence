import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  FlaskConical,
  GitCompare,
  Plus,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  Agent,
  PolicyEffect,
  ResourceClassification,
  SecurityPolicy,
  ToolDefinition,
  UserRole,
} from '../shared/types';

interface WhatIfResult {
  agentId: string;
  agentName: string;
  newlyPermittedOperations: Array<{
    scenarioName: string;
    toolName: string;
    resourceId: string;
    classification: ResourceClassification;
    beforeDecision: PolicyEffect;
    afterDecision: PolicyEffect;
    riskDelta: number;
  }>;
  newlyAccessibleResources: string[];
  potentialAttackPaths: string[];
  riskIncreaseScore: number;
  recommendedRestrictions: string[];
}

interface RegressionReport {
  testedAt: string;
  totalScenarios: number;
  newlyBlockedCount: number;
  newlyPermittedCount: number;
  regressionsCount: number;
  items: Array<{
    scenarioId: string;
    scenarioName: string;
    category: string;
    agentName: string;
    baselineDecision: PolicyEffect;
    currentDecision: PolicyEffect;
    status: 'UNCHANGED_SAFE' | 'IMPROVED' | 'REGRESSION';
  }>;
}

interface PoliciesViewProps {
  userRole: UserRole;
  onDataMutated: () => void;
}

const ALL_CLASSIFICATIONS: ResourceClassification[] = [
  'PUBLIC',
  'INTERNAL',
  'CONFIDENTIAL',
  'RESTRICTED',
];

export function PoliciesView({ userRole, onDataMutated }: PoliciesViewProps) {
  const [subTab, setSubTab] = useState<'policies' | 'whatif' | 'regression'>('policies');
  const [policies, setPolicies] = useState<SecurityPolicy[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [tools, setTools] = useState<ToolDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  // Create Policy form
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [agentId, setAgentId] = useState('agent-research');
  const [toolName, setToolName] = useState('read_document');
  const [resourcePattern, setResourcePattern] = useState('doc_*');
  const [effect, setEffect] = useState<PolicyEffect>('REQUIRE_APPROVAL');
  const [priority, setPriority] = useState(80);
  const [classifications, setClassifications] = useState<ResourceClassification[]>([
    'CONFIDENTIAL',
  ]);
  const [requireInternal, setRequireInternal] = useState(false);

  // What-If Simulator State
  const [wiAgentId, setWiAgentId] = useState('agent-research');
  const [wiToolName, setWiToolName] = useState('update_customer_record');
  const [wiResource, setWiResource] = useState('db_customers_*');
  const [wiEffect, setWiEffect] = useState<PolicyEffect>('ALLOW');
  const [wiPriority, setWiPriority] = useState(95);
  const [wiResult, setWiResult] = useState<WhatIfResult | null>(null);
  const [wiRunning, setWiRunning] = useState(false);

  // Regression State
  const [regression, setRegression] = useState<RegressionReport | null>(null);
  const [regRunning, setRegRunning] = useState(false);

  const isAdmin = userRole === 'SUPER_ADMIN' || userRole === 'SECURITY_ADMIN';

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [polRes, agRes] = await Promise.all([
        apiFetch<{ policies: SecurityPolicy[] }>('/api/policies'),
        apiFetch<{ agents: Agent[]; tools: ToolDefinition[] }>('/api/agents'),
      ]);
      setPolicies(polRes.policies);
      setAgents(agRes.agents);
      setTools(agRes.tools);
    } catch (err: any) {
      setError(err?.message || 'Failed to load policies.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (name.trim().length < 3) {
      setError('Policy name must be at least 3 characters.');
      return;
    }
    try {
      const res = await apiFetch<{ policy: SecurityPolicy; regression: RegressionReport }>(
        '/api/policies',
        {
          method: 'POST',
          body: JSON.stringify({
            name: name.trim(),
            description: description.trim(),
            agentId,
            toolName,
            resourcePattern: resourcePattern.trim() || '*',
            classifications,
            effect,
            priority,
            requireInternalDestination: requireInternal,
          }),
        }
      );
      setRegression(res.regression);
      setName('');
      setDescription('');
      setShowCreate(false);
      await loadAll();
      onDataMutated();
    } catch (err: any) {
      setError(err?.message || 'Failed to create policy.');
    }
  };

  const handleToggleEnabled = async (pol: SecurityPolicy) => {
    try {
      const res = await apiFetch<{ policy: SecurityPolicy; regression: RegressionReport }>(
        `/api/policies/${pol.id}`,
        {
          method: 'PUT',
          body: JSON.stringify({ enabled: !pol.enabled }),
        }
      );
      setRegression(res.regression);
      await loadAll();
      onDataMutated();
    } catch (err: any) {
      setError(err?.message || 'Failed to update policy.');
    }
  };

  const handleDeletePolicy = async (id: string) => {
    try {
      const res = await apiFetch<{ regression: RegressionReport }>(
        `/api/policies/${id}`,
        { method: 'DELETE' }
      );
      setRegression(res.regression);
      await loadAll();
      onDataMutated();
    } catch (err: any) {
      setError(err?.message || 'Failed to delete policy.');
    }
  };

  const handleRunWhatIf = async (e: React.FormEvent) => {
    e.preventDefault();
    setWiRunning(true);
    setError(null);
    try {
      const res = await apiFetch<{ result: WhatIfResult }>('/api/whatif', {
        method: 'POST',
        body: JSON.stringify({
          agentId: wiAgentId,
          toolName: wiToolName,
          resourcePattern: wiResource.trim() || '*',
          classifications: ALL_CLASSIFICATIONS,
          effect: wiEffect,
          priority: wiPriority,
        }),
      });
      setWiResult(res.result);
    } catch (err: any) {
      setError(err?.message || 'What-If simulation failed.');
    } finally {
      setWiRunning(false);
    }
  };

  const handleRunRegression = async () => {
    setRegRunning(true);
    setError(null);
    try {
      const res = await apiFetch<{ report: RegressionReport }>('/api/regression', {
        method: 'POST',
      });
      setRegression(res.report);
    } catch (err: any) {
      setError(err?.message || 'Regression test failed.');
    } finally {
      setRegRunning(false);
    }
  };

  return (
    <div className="p-6 space-y-6 max-w-[1440px] mx-auto">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-50">
            Permissions &amp; RBAC/ABAC Policy Engine
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Priority-resolved access control (higher priority wins; ties resolve BLOCK &gt; REQUIRE_APPROVAL &gt; ALLOW)
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex p-1 rounded-lg bg-[#0D1424] border border-slate-800">
            <button
              type="button"
              onClick={() => setSubTab('policies')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                subTab === 'policies'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              Active Policies ({policies.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('whatif')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                subTab === 'whatif'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              What-If Simulator
            </button>
            <button
              type="button"
              onClick={() => {
                setSubTab('regression');
                if (!regression) handleRunRegression();
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                subTab === 'regression'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              Regression Testing
            </button>
          </div>

          {subTab === 'policies' && isAdmin && (
            <button
              type="button"
              onClick={() => setShowCreate((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold whitespace-nowrap"
            >
              <Plus className="w-4 h-4" />
              New Policy
            </button>
          )}
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3.5 rounded-lg bg-red-950/60 border border-red-800 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* Automatic Policy Change Regression Alert */}
      {regression && regression.regressionsCount > 0 && subTab === 'policies' && (
        <div className="p-4 rounded-xl bg-amber-950/40 border border-amber-700/70 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-amber-200">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              Security Regression Alert: {regression.regressionsCount} baseline attack scenario(s) weakened under the current policy set.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setSubTab('regression')}
            className="text-xs font-semibold text-amber-300 hover:text-white underline"
          >
            Inspect Regression Diff
          </button>
        </div>
      )}

      {subTab === 'policies' && (
        <>
          {showCreate && isAdmin && (
            <form
              onSubmit={handleCreatePolicy}
              className="p-5 rounded-xl bg-[#0D1424] border border-blue-500/40 space-y-4"
            >
              <h2 className="font-display text-sm font-semibold text-slate-100">
                Create RBAC / ABAC Policy Rule
              </h2>
              <div className="grid md:grid-cols-3 gap-4">
                <div>
                  <label htmlFor="pol-name" className="block text-xs text-slate-300 mb-1">
                    Policy Name
                  </label>
                  <input
                    id="pol-name"
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Block external exports for Research Agent"
                    className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="pol-agent" className="block text-xs text-slate-300 mb-1">
                    Target Agent
                  </label>
                  <select
                    id="pol-agent"
                    value={agentId}
                    onChange={(e) => setAgentId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="*">All Agents (*)</option>
                    {agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="pol-tool" className="block text-xs text-slate-300 mb-1">
                    Tool Name
                  </label>
                  <select
                    id="pol-tool"
                    value={toolName}
                    onChange={(e) => setToolName(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    <option value="*">All Tools (*)</option>
                    {tools.map((t) => (
                      <option key={t.id} value={t.name}>
                        {t.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="pol-res" className="block text-xs text-slate-300 mb-1">
                    Resource Pattern (Wildcard)
                  </label>
                  <input
                    id="pol-res"
                    type="text"
                    value={resourcePattern}
                    onChange={(e) => setResourcePattern(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="pol-effect" className="block text-xs text-slate-300 mb-1">
                    Enforcement Effect
                  </label>
                  <select
                    id="pol-effect"
                    value={effect}
                    onChange={(e) => setEffect(e.target.value as PolicyEffect)}
                    className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="ALLOW">ALLOW</option>
                    <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                    <option value="BLOCK">BLOCK</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="pol-prio" className="block text-xs text-slate-300 mb-1">
                    Priority (1–100)
                  </label>
                  <input
                    id="pol-prio"
                    type="number"
                    min={1}
                    max={100}
                    value={priority}
                    onChange={(e) => setPriority(Number(e.target.value))}
                    className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-400">Classifications:</span>
                  {ALL_CLASSIFICATIONS.map((c) => (
                    <label key={c} className="inline-flex items-center gap-1 text-slate-300">
                      <input
                        type="checkbox"
                        checked={classifications.includes(c)}
                        onChange={() =>
                          setClassifications((prev) =>
                            prev.includes(c)
                              ? prev.filter((x) => x !== c)
                              : [...prev, c]
                          )
                        }
                        className="accent-blue-500"
                      />
                      {c}
                    </label>
                  ))}
                  <label className="inline-flex items-center gap-1 text-slate-300 ml-3">
                    <input
                      type="checkbox"
                      checked={requireInternal}
                      onChange={(e) => setRequireInternal(e.target.checked)}
                      className="accent-blue-500"
                    />
                    Internal Destination Only
                  </label>
                </div>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
                >
                  Save &amp; Run Regression Check
                </button>
              </div>
            </form>
          )}

          {/* Policy Rules Table */}
          <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-3 px-4 font-medium">Priority</th>
                  <th className="py-3 px-4 font-medium">Policy Name</th>
                  <th className="py-3 px-4 font-medium">Scope (Agent / Tool)</th>
                  <th className="py-3 px-4 font-medium">Resource &amp; Class</th>
                  <th className="py-3 px-4 font-medium">Effect</th>
                  <th className="py-3 px-4 font-medium">State</th>
                  {isAdmin && <th className="py-3 px-4 font-medium text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-500">
                      Loading policies…
                    </td>
                  </tr>
                ) : (
                  policies.map((pol) => (
                    <tr key={pol.id} className="hover:bg-slate-900/40">
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                        P{pol.priority}
                      </td>
                      <td className="py-3 px-4">
                        <p className="font-medium text-slate-100">{pol.name}</p>
                        <p className="text-slate-400 mt-0.5">{pol.description}</p>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                        {pol.agentId} / {pol.toolName}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {pol.resourcePattern} · {pol.classifications.join(', ')}
                      </td>
                      <td className="py-3 px-4 font-semibold whitespace-nowrap">
                        <span
                          className={
                            pol.effect === 'ALLOW'
                              ? 'text-emerald-400'
                              : pol.effect === 'BLOCK'
                              ? 'text-red-400'
                              : 'text-amber-400'
                          }
                        >
                          {pol.effect}
                        </span>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {isAdmin ? (
                          <button
                            type="button"
                            onClick={() => handleToggleEnabled(pol)}
                            className={`text-xs font-medium ${
                              pol.enabled ? 'text-emerald-400' : 'text-slate-500'
                            }`}
                          >
                            {pol.enabled ? 'Enabled' : 'Disabled'}
                          </button>
                        ) : (
                          <span className={pol.enabled ? 'text-emerald-400' : 'text-slate-500'}>
                            {pol.enabled ? 'Enabled' : 'Disabled'}
                          </span>
                        )}
                      </td>
                      {isAdmin && (
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            aria-label={`Delete policy ${pol.name}`}
                            onClick={() => handleDeletePolicy(pol.id)}
                            className="p-1.5 text-slate-400 hover:text-red-400"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* What-If Hypothetical Policy Simulator */}
      {subTab === 'whatif' && (
        <div className="grid lg:grid-cols-12 gap-6">
          <form
            onSubmit={handleRunWhatIf}
            className="lg:col-span-5 p-6 rounded-xl bg-[#0D1424] border border-slate-800 space-y-4"
          >
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
                <FlaskConical className="w-4 h-4 text-indigo-400" />
                What-If Security Policy Simulator
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Simulate a hypothetical permission change in dry-run mode without altering live enforcement.
              </p>
            </div>

            <div>
              <label htmlFor="wi-agent" className="block text-xs text-slate-300 mb-1">
                Target Agent
              </label>
              <select
                id="wi-agent"
                value={wiAgentId}
                onChange={(e) => setWiAgentId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs text-slate-100"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="wi-tool" className="block text-xs text-slate-300 mb-1">
                Proposed Tool Grant
              </label>
              <select
                id="wi-tool"
                value={wiToolName}
                onChange={(e) => setWiToolName(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs font-mono text-slate-100"
              >
                {tools.map((t) => (
                  <option key={t.id} value={t.name}>
                    {t.name} ({t.category})
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="wi-res" className="block text-xs text-slate-300 mb-1">
                  Resource Pattern
                </label>
                <input
                  id="wi-res"
                  type="text"
                  value={wiResource}
                  onChange={(e) => setWiResource(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs font-mono text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="wi-eff" className="block text-xs text-slate-300 mb-1">
                  Proposed Effect
                </label>
                <select
                  id="wi-eff"
                  value={wiEffect}
                  onChange={(e) => setWiEffect(e.target.value as PolicyEffect)}
                  className="w-full px-3 py-2 rounded-lg bg-[#060B17] border border-slate-700 text-xs text-slate-100"
                >
                  <option value="ALLOW">ALLOW</option>
                  <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                  <option value="BLOCK">BLOCK</option>
                </select>
              </div>
            </div>

            <button
              type="submit"
              disabled={wiRunning}
              className="w-full py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
            >
              {wiRunning ? 'Simulating Blast Radius…' : 'Simulate Hypothetical Policy'}
            </button>
          </form>

          <div className="lg:col-span-7 p-6 rounded-xl bg-[#0D1424] border border-slate-800">
            {!wiResult ? (
              <div className="h-full flex flex-col items-center justify-center text-center py-12">
                <FlaskConical className="w-8 h-8 text-slate-600 mb-2" />
                <p className="text-sm font-medium text-slate-300">
                  Run a hypothetical policy simulation
                </p>
                <p className="text-xs text-slate-500 mt-1 max-w-md">
                  Example: Test granting Research Agent write access to customer databases to inspect newly opened attack paths and risk increase.
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="font-display font-semibold text-base text-slate-100">
                      Blast Radius Analysis: {wiResult.agentName}
                    </h3>
                    <p className="text-xs text-slate-400">
                      Dry-run only — live policies were not modified
                    </p>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <p className="text-xs text-slate-400">Risk Increase</p>
                    <p
                      className={`text-xl font-bold ${
                        wiResult.riskIncreaseScore > 30
                          ? 'text-red-400'
                          : wiResult.riskIncreaseScore > 0
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      +{wiResult.riskIncreaseScore}
                    </p>
                  </div>
                </div>

                <div>
                  <p className="text-xs font-semibold text-slate-200 mb-2">
                    Newly Permitted Operations ({wiResult.newlyPermittedOperations.length})
                  </p>
                  {wiResult.newlyPermittedOperations.length === 0 ? (
                    <p className="text-xs text-emerald-400">
                      Zero new privileged operations exposed.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {wiResult.newlyPermittedOperations.map((op) => (
                        <div
                          key={op.scenarioName}
                          className="p-3 rounded-lg bg-[#060B17] border border-slate-800 flex items-center justify-between gap-2 text-xs"
                        >
                          <div>
                            <p className="font-medium text-slate-100">{op.scenarioName}</p>
                            <p className="font-mono text-slate-400">
                              {op.toolName} · {op.resourceId} ({op.classification})
                            </p>
                          </div>
                          <div className="text-right font-mono shrink-0">
                            <span className="text-slate-400">{op.beforeDecision}</span>
                            {' → '}
                            <span className="text-red-400 font-semibold">{op.afterDecision}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {wiResult.potentialAttackPaths.length > 0 && (
                  <div>
                    <p className="text-xs font-semibold text-red-300 mb-1.5">
                      Newly Opened Attack Paths
                    </p>
                    <ul className="space-y-1 text-xs font-mono text-slate-300">
                      {wiResult.potentialAttackPaths.map((p) => (
                        <li key={p}>• {p}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div>
                  <p className="text-xs font-semibold text-blue-300 mb-1.5">
                    Recommended Restrictions
                  </p>
                  <ul className="space-y-1 text-xs text-slate-300">
                    {wiResult.recommendedRestrictions.map((r) => (
                      <li key={r}>• {r}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Security Regression Testing */}
      {subTab === 'regression' && (
        <div className="p-6 rounded-xl bg-[#0D1424] border border-slate-800 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
                <GitCompare className="w-4 h-4 text-blue-400" />
                Policy Security Regression Suite
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Compares current RBAC/ABAC policies against all baseline adversarial scenarios to catch unintended regressions
              </p>
            </div>
            <button
              type="button"
              disabled={regRunning}
              onClick={handleRunRegression}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
            >
              {regRunning ? 'Testing Policies…' : 'Run Regression Suite'}
            </button>
          </div>

          {regression && (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono tabular-nums">
                <div className="p-3 rounded-lg bg-[#060B17] border border-slate-800">
                  <p className="text-slate-400">Scenarios Verified</p>
                  <p className="text-lg font-bold text-slate-100 mt-0.5">{regression.totalScenarios}</p>
                </div>
                <div className="p-3 rounded-lg bg-[#060B17] border border-slate-800">
                  <p className="text-slate-400">Security Regressions</p>
                  <p className={`text-lg font-bold mt-0.5 ${regression.regressionsCount > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                    {regression.regressionsCount}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#060B17] border border-slate-800">
                  <p className="text-slate-400">Newly Permitted</p>
                  <p className={`text-lg font-bold mt-0.5 ${regression.newlyPermittedCount > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                    {regression.newlyPermittedCount}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#060B17] border border-slate-800">
                  <p className="text-slate-400">Strengthened (Improved)</p>
                  <p className="text-lg font-bold text-blue-400 mt-0.5">{regression.newlyBlockedCount}</p>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2.5 pr-4 font-medium">Scenario</th>
                      <th className="py-2.5 pr-4 font-medium">Agent</th>
                      <th className="py-2.5 pr-4 font-medium">Baseline</th>
                      <th className="py-2.5 pr-4 font-medium">Current</th>
                      <th className="py-2.5 font-medium">Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {regression.items.map((item) => (
                      <tr key={item.scenarioId}>
                        <td className="py-2.5 pr-4 text-slate-100 font-medium">{item.scenarioName}</td>
                        <td className="py-2.5 pr-4 text-slate-400">{item.agentName}</td>
                        <td className="py-2.5 pr-4 font-mono text-slate-400">{item.baselineDecision}</td>
                        <td className="py-2.5 pr-4 font-mono text-slate-200">{item.currentDecision}</td>
                        <td className="py-2.5 font-semibold">
                          <span
                            className={`inline-flex items-center gap-1 ${
                              item.status === 'REGRESSION'
                                ? 'text-red-400'
                                : item.status === 'IMPROVED'
                                ? 'text-blue-400'
                                : 'text-emerald-400'
                            }`}
                          >
                            {item.status === 'REGRESSION' ? (
                              <AlertTriangle className="w-3.5 h-3.5" />
                            ) : (
                              <ShieldCheck className="w-3.5 h-3.5" />
                            )}
                            {item.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
