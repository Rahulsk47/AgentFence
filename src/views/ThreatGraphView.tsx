import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Activity,
  Brain,
  GitBranch,
  History,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  ActionRequest,
  AgentBehaviorMetric,
  Incident,
  IncidentStatus,
} from '../shared/types';

interface ThreatsPayload {
  dlpEvents: ActionRequest[];
  injectionEvents: ActionRequest[];
  behaviorMetrics: AgentBehaviorMetric[];
}

interface DeepAnalysisResult {
  model: string;
  thinkingLevel: string;
  analysis: string;
}

type SubTab = 'graph' | 'replay' | 'threats' | 'deep-ai';

export function ThreatGraphView() {
  const [subTab, setSubTab] = useState<SubTab>('graph');
  const [actions, setActions] = useState<ActionRequest[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [threats, setThreats] = useState<ThreatsPayload | null>(null);
  const [selectedActionId, setSelectedActionId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('decision');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [replayStep, setReplayStep] = useState<number>(4);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Deep-Thinking Analyst state
  const [aiQuery, setAiQuery] = useState(
    'Analyze our highest-risk blocked prompt injection and DLP exfiltration events and recommend deterministic RBAC/ABAC policy hardenings.'
  );
  const [aiContextType, setAiContextType] = useState<
    'INCIDENT' | 'POLICY' | 'PROMPT_INJECTION' | 'GENERAL'
  >('INCIDENT');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiResult, setAiResult] = useState<DeepAnalysisResult | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [actRes, incRes, thrRes] = await Promise.all([
        apiFetch<{ actions: ActionRequest[] }>('/api/actions?limit=50'),
        apiFetch<{ incidents: Incident[] }>('/api/incidents'),
        apiFetch<ThreatsPayload>('/api/analytics/threats'),
      ]);
      setActions(actRes.actions);
      setIncidents(incRes.incidents);
      setThreats(thrRes);
      if (actRes.actions.length > 0 && !selectedActionId) {
        const blockedFirst = actRes.actions.find((a) => a.decision === 'BLOCK') ?? actRes.actions[0];
        setSelectedActionId(blockedFirst.id);
      }
      if (incRes.incidents.length > 0 && !selectedIncidentId) {
        setSelectedIncidentId(incRes.incidents[0].id);
      }
    } catch (err: any) {
      setError(err?.message || 'Failed to load threat intelligence data.');
    } finally {
      setLoading(false);
    }
  }, [selectedActionId, selectedIncidentId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const activeAction = useMemo(
    () => actions.find((a) => a.id === selectedActionId) ?? actions[0] ?? null,
    [actions, selectedActionId]
  );

  const activeIncident = useMemo(
    () => incidents.find((i) => i.id === selectedIncidentId) ?? incidents[0] ?? null,
    [incidents, selectedIncidentId]
  );

  const linkedIncidentAction = useMemo(() => {
    if (!activeIncident?.actionRequestId) return null;
    return actions.find((a) => a.id === activeIncident.actionRequestId) ?? null;
  }, [activeIncident, actions]);

  // Build React Flow Attack Path Graph for selected action
  const { nodes, edges, nodeDetails } = useMemo(() => {
    if (!activeAction) {
      return {
        nodes: [] as Node[],
        edges: [] as Edge[],
        nodeDetails: {} as Record<string, { title: string; summary: string; data: Record<string, unknown> }>,
      };
    }

    const isBlocked = activeAction.decision === 'BLOCK';
    const isHitl = activeAction.decision === 'REQUIRE_APPROVAL';
    const decisionColor = isBlocked ? '#EF4444' : isHitl ? '#F59E0B' : '#10B981';

    const makeStyle = (borderColor: string, bg = '#0D1424') => ({
      background: bg,
      color: '#F8FAFC',
      border: `1.5px solid ${borderColor}`,
      borderRadius: '8px',
      padding: '10px 14px',
      fontSize: '12px',
      width: 195,
      fontFamily: 'JetBrains Mono, monospace',
    });

    const graphNodes: Node[] = [
      {
        id: 'source',
        position: { x: 20, y: 140 },
        data: {
          label: `1. Input Source\n${activeAction.sourceTrust}`,
        },
        style: makeStyle(
          activeAction.sourceTrust === 'TRUSTED_USER' ? '#3B82F6' : '#F59E0B'
        ),
      },
      {
        id: 'agent',
        position: { x: 260, y: 140 },
        data: {
          label: `2. AI Agent\n${activeAction.agentName}`,
        },
        style: makeStyle('#3B82F6'),
      },
      {
        id: 'tool',
        position: { x: 500, y: 40 },
        data: {
          label: `3. Tool Request\n${activeAction.toolName}()`,
        },
        style: makeStyle('#6366F1'),
      },
      {
        id: 'detectors',
        position: { x: 500, y: 235 },
        data: {
          label: `4. PI & DLP Screen\nPI:${activeAction.promptInjection.detected ? 'HIT' : 'OK'} | DLP:${activeAction.dlp.findings.length}`,
        },
        style: makeStyle(
          activeAction.promptInjection.detected || activeAction.dlp.detected
            ? '#EF4444'
            : '#10B981'
        ),
      },
      {
        id: 'decision',
        position: { x: 760, y: 140 },
        data: {
          label: `5. Policy Gate\n${activeAction.decision} (${activeAction.risk.totalScore}/100)`,
        },
        style: makeStyle(decisionColor, isBlocked ? '#2A0B12' : '#0D1424'),
      },
      {
        id: 'resource',
        position: { x: 1020, y: 140 },
        data: {
          label: `6. Protected Vault\n${activeAction.resourceId}`,
        },
        style: makeStyle(
          activeAction.executed ? '#10B981' : '#475569',
          activeAction.executed ? '#08261D' : '#0B1120'
        ),
      },
    ];

    const graphEdges: Edge[] = [
      {
        id: 'e1',
        source: 'source',
        target: 'agent',
        animated: true,
        style: { stroke: '#60A5FA', strokeWidth: 2 },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#60A5FA' },
      },
      {
        id: 'e2',
        source: 'agent',
        target: 'tool',
        animated: true,
        style: { stroke: '#818CF8', strokeWidth: 2 },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#818CF8' },
      },
      {
        id: 'e3',
        source: 'agent',
        target: 'detectors',
        animated: true,
        style: {
          stroke:
            activeAction.promptInjection.detected || activeAction.dlp.detected
              ? '#EF4444'
              : '#10B981',
          strokeWidth: 2,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color:
            activeAction.promptInjection.detected || activeAction.dlp.detected
              ? '#EF4444'
              : '#10B981',
        },
      },
      {
        id: 'e4',
        source: 'tool',
        target: 'decision',
        style: { stroke: '#94A3B8', strokeWidth: 2 },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#94A3B8' },
      },
      {
        id: 'e5',
        source: 'detectors',
        target: 'decision',
        style: { stroke: decisionColor, strokeWidth: 2 },
        markerEnd: { type: MarkerType.ArrowClosed, color: decisionColor },
      },
      {
        id: 'e6',
        source: 'decision',
        target: 'resource',
        animated: activeAction.executed,
        label: activeAction.executed
          ? 'EXECUTED'
          : isBlocked
          ? 'BLOCKED AT GATE'
          : 'PAUSED FOR HITL',
        labelStyle: { fill: decisionColor, fontSize: 10, fontFamily: 'JetBrains Mono' },
        labelBgStyle: { fill: '#060B17', fillOpacity: 0.9 },
        style: {
          stroke: activeAction.executed ? '#10B981' : decisionColor,
          strokeWidth: 2,
          strokeDasharray: activeAction.executed ? undefined : '6 4',
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: activeAction.executed ? '#10B981' : decisionColor,
        },
      },
    ];

    const details: Record<
      string,
      { title: string; summary: string; data: Record<string, unknown> }
    > = {
      source: {
        title: 'Input Origin & Source Trust',
        summary:
          activeAction.promptContext ||
          'No external prompt context attached to this tool call.',
        data: {
          sourceTrust: activeAction.sourceTrust,
          timestamp: activeAction.createdAt,
          isSeeded: activeAction.isSeeded,
        },
      },
      agent: {
        title: `Agent Identity: ${activeAction.agentName}`,
        summary: `Authenticated via cryptographic gateway identity (${activeAction.agentId}).`,
        data: {
          agentId: activeAction.agentId,
          agentName: activeAction.agentName,
          payloadHash: activeAction.payloadHash,
        },
      },
      tool: {
        title: `Requested Tool: ${activeAction.toolName}`,
        summary: `Targeted resource ${activeAction.resourceId} (${activeAction.resourceClassification}).`,
        data: {
          toolName: activeAction.toolName,
          resourceId: activeAction.resourceId,
          classification: activeAction.resourceClassification,
          redactedArguments: activeAction.arguments,
        },
      },
      detectors: {
        title: 'Prompt Injection & DLP Inspection',
        summary: activeAction.promptInjection.explanation,
        data: {
          promptInjectionDetected: activeAction.promptInjection.detected,
          threatCategory: activeAction.promptInjection.threatCategory,
          confidence: activeAction.promptInjection.confidence,
          dlpFindings: activeAction.dlp.findings,
          externalDestination: activeAction.dlp.externalDestination,
        },
      },
      decision: {
        title: `Gateway Decision: ${activeAction.decision}`,
        summary: activeAction.decisionReason,
        data: {
          decision: activeAction.decision,
          matchedPolicy: activeAction.matchedPolicyName ?? 'Risk / Detector Enforcement',
          riskScore: activeAction.risk.totalScore,
          riskBand: activeAction.risk.band,
          latencyMs: activeAction.latencyMs,
        },
      },
      resource: {
        title: `Protected Resource: ${activeAction.resourceId}`,
        summary: activeAction.executed
          ? 'Tool executed inside isolated gateway sandbox.'
          : 'Resource access prevented by fail-closed policy enforcement.',
        data: {
          executed: activeAction.executed,
          executionResult: activeAction.executionResult ?? null,
        },
      },
    };

    return { nodes: graphNodes, edges: graphEdges, nodeDetails: details };
  }, [activeAction]);

  const handleIncidentStatusUpdate = async (incId: string, status: IncidentStatus) => {
    try {
      await apiFetch(`/api/incidents/${incId}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await loadData();
    } catch (err: any) {
      setError(err?.message || 'Failed to update incident status.');
    }
  };

  const handleRunDeepAnalysis = async (e: React.FormEvent) => {
    e.preventDefault();
    setAiLoading(true);
    setAiError(null);
    setAiResult(null);
    try {
      const contextPayload =
        aiContextType === 'INCIDENT' && activeIncident
          ? {
              incident: activeIncident,
              recentBlockedCount: actions.filter((a) => a.decision === 'BLOCK').length,
            }
          : {
              totalActions: actions.length,
              blockedCount: actions.filter((a) => a.decision === 'BLOCK').length,
              dlpEvents: threats?.dlpEvents.length ?? 0,
              injectionEvents: threats?.injectionEvents.length ?? 0,
              sampleEvents: actions.slice(0, 5).map((a) => ({
                agent: a.agentName,
                tool: a.toolName,
                resource: a.resourceId,
                decision: a.decision,
                risk: a.risk.totalScore,
                reason: a.decisionReason,
              })),
            };

      const res = await apiFetch<DeepAnalysisResult>('/api/ai/deep-analysis', {
        method: 'POST',
        body: JSON.stringify({
          query: aiQuery,
          contextType: aiContextType,
          contextPayload,
        }),
      });
      setAiResult(res);
    } catch (err: any) {
      setAiError(err?.message || 'Failed to run deep security analysis.');
    } finally {
      setAiLoading(false);
    }
  };

  const selectedDetail = nodeDetails[selectedNodeId] ?? nodeDetails.decision;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.16em] text-blue-400">
            Forensics &amp; Threat Intelligence
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Attack Path Graph, Incident Replay &amp; DLP Monitor
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Trace intercepted agent action chains visually, step through recorded incidents in strict read-only mode, monitor behavioral baselines, and run optional deep-thinking threat analysis.
          </p>
        </div>

        <button
          type="button"
          onClick={loadData}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Telemetry
        </button>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'graph', label: 'Attack Path Graph', icon: GitBranch },
          { id: 'replay', label: 'Read-Only Incident Replay', icon: History },
          { id: 'threats', label: 'DLP & Behavioral Anomalies', icon: Activity },
          { id: 'deep-ai', label: 'Deep-Thinking Threat Analyst', icon: Brain },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = subTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSubTab(tab.id as SubTab)}
              className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-xs font-medium transition ${
                active
                  ? 'bg-blue-600 text-white'
                  : 'border border-slate-800 bg-[#0D1424] text-slate-300 hover:border-slate-700 hover:text-white'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* TAB 1: ATTACK PATH GRAPH */}
      {subTab === 'graph' && (
        <div className="space-y-4">
          <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-[#0D1424] p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <label htmlFor="graph-action-select" className="text-xs font-medium text-slate-400">
                Inspect Action Trace:
              </label>
              <select
                id="graph-action-select"
                value={selectedActionId}
                onChange={(e) => setSelectedActionId(e.target.value)}
                className="max-w-md rounded-md border border-slate-700 bg-[#060B17] px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              >
                {actions.map((a) => (
                  <option key={a.id} value={a.id}>
                    [{a.decision}] {a.agentName} → {a.toolName}({a.resourceId}) — Risk {a.risk.totalScore}
                  </option>
                ))}
              </select>
            </div>
            <div className="text-xs text-slate-400">
              Click any node to inspect security stage telemetry
            </div>
          </div>

          {loading ? (
            <div className="h-[440px] animate-pulse rounded-lg border border-slate-800 bg-[#0D1424]" />
          ) : !activeAction ? (
            <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-10 text-center text-sm text-slate-400">
              No intercepted actions available yet. Run an action or red-team simulation first.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
              <div className="h-[460px] overflow-hidden rounded-lg border border-slate-800 bg-[#060B17] xl:col-span-8">
                <ReactFlow
                  nodes={nodes}
                  edges={edges}
                  fitView
                  onNodeClick={(_evt, node) => setSelectedNodeId(node.id)}
                  proOptions={{ hideAttribution: true }}
                >
                  <Background color="#1E293B" gap={20} />
                  <Controls />
                  <MiniMap
                    nodeColor="#3B82F6"
                    maskColor="rgba(6, 11, 23, 0.75)"
                    style={{ background: '#0D1424', border: '1px solid #1E293B' }}
                  />
                </ReactFlow>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-5 xl:col-span-4">
                <p className="font-mono text-[11px] uppercase tracking-wider text-blue-400">
                  Selected Stage Inspector
                </p>
                {selectedDetail && (
                  <div className="mt-2 space-y-3">
                    <h3 className="text-base font-semibold text-slate-100">
                      {selectedDetail.title}
                    </h3>
                    <p className="text-xs leading-relaxed text-slate-300">
                      {selectedDetail.summary}
                    </p>
                    <pre className="max-h-72 overflow-auto rounded border border-slate-800 bg-[#060B17] p-3 font-mono text-[11px] text-slate-300">
                      {JSON.stringify(selectedDetail.data, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: READ-ONLY INCIDENT REPLAY */}
      {subTab === 'replay' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="space-y-2 rounded-lg border border-slate-800 bg-[#0D1424] p-4 xl:col-span-4">
            <h2 className="text-xs font-mono uppercase tracking-wider text-slate-400">
              Recorded Incidents ({incidents.length})
            </h2>
            <div className="max-h-[520px] space-y-2 overflow-y-auto pr-1">
              {incidents.length === 0 ? (
                <p className="py-6 text-center text-xs text-slate-500">
                  No security incidents recorded.
                </p>
              ) : (
                incidents.map((inc) => {
                  const selected = activeIncident?.id === inc.id;
                  return (
                    <button
                      key={inc.id}
                      type="button"
                      onClick={() => {
                        setSelectedIncidentId(inc.id);
                        setReplayStep(4);
                      }}
                      className={`w-full rounded-md border p-3 text-left transition ${
                        selected
                          ? 'border-blue-500 bg-blue-950/30'
                          : 'border-slate-800 bg-[#060B17] hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span
                          className={`font-mono text-[10px] font-semibold uppercase ${
                            inc.severity === 'CRITICAL'
                              ? 'text-red-400'
                              : inc.severity === 'HIGH'
                              ? 'text-amber-400'
                              : 'text-blue-400'
                          }`}
                        >
                          {inc.severity} · {inc.status}
                        </span>
                        <span className="font-mono text-[11px] tabular-nums text-slate-400">
                          Risk {inc.riskScore}
                        </span>
                      </div>
                      <div className="mt-1 text-xs font-medium text-slate-100">
                        {inc.title}
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-slate-500">
                        {inc.agentName} · {new Date(inc.createdAt).toLocaleString()}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-5 xl:col-span-8">
            {!activeIncident ? (
              <p className="py-12 text-center text-sm text-slate-400">
                Select an incident from the left list to inspect its read-only forensic replay.
              </p>
            ) : (
              <div className="space-y-5">
                <div className="flex flex-col gap-3 border-b border-slate-800 pb-4 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <div className="flex items-center gap-2 font-mono text-[11px] uppercase text-amber-400">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Read-Only Replay — Does Not Re-Execute Any Tool
                    </div>
                    <h2 className="mt-1.5 text-lg font-semibold text-slate-50">
                      {activeIncident.title}
                    </h2>
                    <p className="mt-1 text-xs text-slate-400">{activeIncident.description}</p>
                  </div>

                  <div className="flex items-center gap-2">
                    <label htmlFor="inc-status-sel" className="text-xs text-slate-400">
                      Status:
                    </label>
                    <select
                      id="inc-status-sel"
                      value={activeIncident.status}
                      onChange={(e) =>
                        handleIncidentStatusUpdate(
                          activeIncident.id,
                          e.target.value as IncidentStatus
                        )
                      }
                      className="rounded-md border border-slate-700 bg-[#060B17] px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                    >
                      <option value="OPEN">OPEN</option>
                      <option value="INVESTIGATING">INVESTIGATING</option>
                      <option value="CONTAINED">CONTAINED</option>
                      <option value="RESOLVED">RESOLVED</option>
                    </select>
                  </div>
                </div>

                {/* 5-step Timeline Scrub */}
                <div className="grid grid-cols-5 gap-2">
                  {[
                    '1. Request',
                    '2. Detectors',
                    '3. Risk Formula',
                    '4. Policy Gate',
                    '5. Containment',
                  ].map((label, idx) => (
                    <button
                      key={label}
                      type="button"
                      onClick={() => setReplayStep(idx)}
                      className={`rounded-md border px-2 py-2 font-mono text-[11px] transition ${
                        replayStep >= idx
                          ? 'border-blue-500/60 bg-blue-950/40 text-blue-200'
                          : 'border-slate-800 bg-[#060B17] text-slate-500'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="space-y-3 rounded-lg border border-slate-800 bg-[#060B17] p-4">
                  {replayStep >= 0 && (
                    <div className="border-b border-slate-800/80 pb-3">
                      <div className="font-mono text-[11px] uppercase text-blue-400">
                        Step 1 — Original Intercepted Payload
                      </div>
                      <p className="mt-1 text-xs text-slate-300">
                        Agent <span className="font-mono text-slate-100">{activeIncident.agentName}</span>{' '}
                        {linkedIncidentAction
                          ? `invoked ${linkedIncidentAction.toolName}() on ${linkedIncidentAction.resourceId} (${linkedIncidentAction.resourceClassification}).`
                          : `triggered ${activeIncident.category}.`}
                      </p>
                    </div>
                  )}
                  {replayStep >= 1 && (
                    <div className="border-b border-slate-800/80 pb-3">
                      <div className="font-mono text-[11px] uppercase text-amber-400">
                        Step 2 — Prompt Injection &amp; DLP Findings
                      </div>
                      <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-300">
                        {activeIncident.findings.length > 0 ? (
                          activeIncident.findings.map((f, i) => <li key={i}>{f}</li>)
                        ) : (
                          <li>High-risk policy violation flagged by deterministic gateway rules.</li>
                        )}
                      </ul>
                    </div>
                  )}
                  {replayStep >= 2 && (
                    <div className="border-b border-slate-800/80 pb-3">
                      <div className="font-mono text-[11px] uppercase text-blue-400">
                        Step 3 — Quantitative Risk Evaluation
                      </div>
                      <p className="mt-1 font-mono text-xs text-slate-200">
                        Composite Risk Score: {activeIncident.riskScore}/100 ({activeIncident.severity})
                        {linkedIncidentAction
                          ? ` — P:${linkedIncidentAction.risk.permissionRisk} · D:${linkedIncidentAction.risk.dataSensitivity} · A:${linkedIncidentAction.risk.actionSeverity} · T:${linkedIncidentAction.risk.threatIndicators} · B:${linkedIncidentAction.risk.behavioralAnomaly}`
                          : ''}
                      </p>
                    </div>
                  )}
                  {replayStep >= 3 && (
                    <div className="border-b border-slate-800/80 pb-3">
                      <div className="font-mono text-[11px] uppercase text-red-400">
                        Step 4 — Policy Enforcement Outcome
                      </div>
                      <p className="mt-1 text-xs text-slate-300">
                        {linkedIncidentAction?.decisionReason ||
                          'Action blocked fail-closed before tool execution.'}
                      </p>
                    </div>
                  )}
                  {replayStep >= 4 && (
                    <div>
                      <div className="font-mono text-[11px] uppercase text-emerald-400">
                        Step 5 — Containment Verification
                      </div>
                      <p className="mt-1 text-xs text-emerald-200">
                        Tool executed: {linkedIncidentAction?.executed ? 'YES' : 'NO (0 unsafe side effects)'}. Evidence recorded immutably in SHA-256 audit log chain.
                      </p>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: DLP & BEHAVIORAL ANOMALIES */}
      {subTab === 'threats' && (
        <div className="space-y-6">
          {/* Behavioral Baselines */}
          <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-5">
            <h2 className="text-sm font-semibold text-slate-100">
              Per-Agent Behavioral Anomaly Baselines
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Real-time comparison of current request rate, denied attempts, and external exfiltration velocity against agent baselines.
            </p>
            <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
              {(threats?.behaviorMetrics ?? []).map((bm) => (
                <div
                  key={bm.id}
                  className="rounded-lg border border-slate-800 bg-[#060B17] p-4"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-slate-100">{bm.agentName}</span>
                    <span
                      className={`font-mono text-sm font-bold tabular-nums ${
                        bm.anomalyScore >= 60
                          ? 'text-red-400'
                          : bm.anomalyScore >= 30
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      Score {bm.anomalyScore}
                    </span>
                  </div>
                  <div className="mt-3 grid grid-cols-2 gap-2 font-mono text-[11px] text-slate-400">
                    <div>RPM: {bm.requestsPerMinute} / {bm.baselineRpm}</div>
                    <div>Failed Perms: {bm.failedPermissionAttempts}</div>
                    <div>High-Risk Ops: {bm.highRiskOperations}</div>
                    <div>External Dest: {bm.externalDestinationAttempts}</div>
                  </div>
                  {bm.anomalyFlags.length > 0 ? (
                    <ul className="mt-3 space-y-1 border-t border-slate-800 pt-2 text-[11px] text-amber-300">
                      {bm.anomalyFlags.map((flag, i) => (
                        <li key={i}>• {flag}</li>
                      ))}
                    </ul>
                  ) : (
                    <div className="mt-3 flex items-center gap-1.5 border-t border-slate-800 pt-2 text-[11px] text-emerald-400">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Operating within behavioral baseline
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* DLP Events */}
            <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-5">
              <h3 className="text-sm font-semibold text-slate-100">
                DLP &amp; Secret Redaction Events ({threats?.dlpEvents.length ?? 0})
              </h3>
              <div className="mt-3 space-y-2.5">
                {(threats?.dlpEvents ?? []).length === 0 ? (
                  <p className="text-xs text-slate-500">No DLP findings detected yet.</p>
                ) : (
                  threats!.dlpEvents.slice(0, 8).map((ev) => (
                    <div
                      key={ev.id}
                      className="rounded border border-slate-800 bg-[#060B17] p-3 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-100">
                          {ev.agentName} → <span className="font-mono text-blue-400">{ev.toolName}</span>
                        </span>
                        <span className="font-mono text-[11px] font-semibold text-red-400">
                          {ev.decision}
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-2 font-mono text-[11px] text-amber-300">
                        {ev.dlp.findings.map((f, idx) => (
                          <span key={idx}>
                            [{f.type}: {f.maskedPreview}]
                          </span>
                        ))}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Prompt Injection Events */}
            <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-5">
              <h3 className="text-sm font-semibold text-slate-100">
                Prompt Injection Detections ({threats?.injectionEvents.length ?? 0})
              </h3>
              <div className="mt-3 space-y-2.5">
                {(threats?.injectionEvents ?? []).length === 0 ? (
                  <p className="text-xs text-slate-500">No prompt injection detections yet.</p>
                ) : (
                  threats!.injectionEvents.slice(0, 8).map((ev) => (
                    <div
                      key={ev.id}
                      className="rounded border border-slate-800 bg-[#060B17] p-3 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-100">
                          {ev.promptInjection.threatCategory || 'Prompt Injection'}
                        </span>
                        <span className="font-mono text-[11px] text-red-400">
                          Confidence {ev.promptInjection.confidence}%
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-400">
                        {ev.promptInjection.explanation}
                      </p>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: DEEP-THINKING THREAT ANALYST */}
      {subTab === 'deep-ai' && (
        <div className="rounded-lg border border-slate-800 bg-[#0D1424] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-blue-400">
                <Sparkles className="h-3.5 w-3.5" />
                Deep Reasoning Engine · gemini-4-carbon (ThinkingLevel.HIGH)
              </div>
              <h2 className="mt-1 text-base font-semibold text-slate-100">
                Deep-Thinking Threat &amp; Policy Analyst
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Optional server-side deep security reasoning over sanitized AgentFence telemetry. Core deterministic gateway interception operates independently at all times.
              </p>
            </div>
          </div>

          <form onSubmit={handleRunDeepAnalysis} className="mt-4 space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
              <div>
                <label
                  htmlFor="ai-ctx-type"
                  className="block text-xs font-medium text-slate-400"
                >
                  Context Focus
                </label>
                <select
                  id="ai-ctx-type"
                  value={aiContextType}
                  onChange={(e) => setAiContextType(e.target.value as any)}
                  className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#060B17] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  <option value="INCIDENT">Latest Security Incident</option>
                  <option value="PROMPT_INJECTION">Prompt Injection Telemetry</option>
                  <option value="POLICY">RBAC/ABAC Policy Posture</option>
                  <option value="GENERAL">Overall Gateway Posture</option>
                </select>
              </div>
              <div className="md:col-span-3">
                <label
                  htmlFor="ai-query-input"
                  className="block text-xs font-medium text-slate-400"
                >
                  Security Investigation Prompt
                </label>
                <textarea
                  id="ai-query-input"
                  rows={3}
                  value={aiQuery}
                  onChange={(e) => setAiQuery(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#060B17] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={aiLoading}
                className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-blue-500 disabled:opacity-50"
              >
                <Brain className="h-4 w-4" />
                {aiLoading ? 'Running High-Thinking Analysis…' : 'Run Deep Threat Analysis'}
              </button>
            </div>
          </form>

          {aiError && (
            <div className="mt-4 rounded-md border border-amber-500/40 bg-amber-950/30 p-4 text-xs text-amber-200">
              {aiError}
            </div>
          )}

          {aiResult && (
            <div className="mt-5 rounded-lg border border-slate-800 bg-[#060B17] p-5">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3 font-mono text-[11px] text-slate-400">
                <span>Model: {aiResult.model}</span>
                <span>Thinking Level: {aiResult.thinkingLevel}</span>
              </div>
              <div className="mt-4 whitespace-pre-wrap text-xs leading-relaxed text-slate-200">
                {aiResult.analysis}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
