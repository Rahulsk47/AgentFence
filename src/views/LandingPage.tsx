import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  ChevronDown,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Activity,
  GitBranch,
  FileSearch,
  KeyRound,
} from 'lucide-react';
import { AgentFenceLogo } from '../components/AgentFenceLogo';
import { GatewayTopology3D } from '../components/GatewayTopology3D';

interface PublicOverview {
  totalAgents: number;
  activeAgents: number;
  totalIntercepted: number;
  allowedActions: number;
  blockedActions: number;
  pendingApprovals: number;
  totalSimulatedAttacks: number;
  containmentRate: number;
  avgLatencyMs: number;
  totalAuditEntries: number;
}

interface LandingPageProps {
  onLaunchDashboard: () => void;
  isAuthenticated: boolean;
}

const PIPELINE_STEPS = [
  {
    step: '01',
    title: 'Fail-Closed Interception',
    detail:
      'Every AI agent tool invocation routes through the AgentFence SDK to the authoritative gateway. If the gateway is unreachable, protected tools never execute.',
  },
  {
    step: '02',
    title: 'Identity & RBAC/ABAC Engine',
    detail:
      'Cryptographic agent API credentials are verified against organization-isolated role, tool, resource classification, and time-window policies.',
  },
  {
    step: '03',
    title: 'Prompt Injection & DLP Screening',
    detail:
      'Hybrid rule-based, pattern, and source-trust detectors catch instruction overrides, secret leakage, PII, and unauthorized external destinations.',
  },
  {
    step: '04',
    title: 'Weighted Risk Scoring',
    detail:
      'Transparent formula R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B classifies every operation across Low, Medium, High, and Critical bands.',
  },
  {
    step: '05',
    title: 'Human-in-the-Loop Approvals',
    detail:
      'High-impact actions pause for administrator sign-off using single-use HMAC tokens bound to request ID, payload hash, approver, and expiration.',
  },
  {
    step: '06',
    title: 'Tamper-Evident Audit Chain',
    detail:
      'Every decision appends to a SHA-256 hash chain anchored with externally stored signed checkpoints to surface record alteration or deletion.',
  },
];

const FAQS = [
  {
    q: 'Why can’t an AI agent enforce its own security guardrails inside its system prompt?',
    a: 'Prompt-level guardrails live inside the same untrusted context window as user inputs and retrieved documents. Indirect prompt injection can override instructions. AgentFence enforces permissions deterministically outside the LLM before any tool executes.',
  },
  {
    q: 'Does AgentFence require a paid LLM API key to enforce security policies?',
    a: 'No. Core identity verification, RBAC/ABAC policy evaluation, prompt injection detection, DLP redaction, risk scoring, approval tokens, and SHA-256 audit logging run 100% deterministically on the backend. Optional deep reasoning analysis via Gemini 4 Carbon augments analyst investigations.',
  },
  {
    q: 'How does AgentFence prevent approval replay or payload tampering?',
    a: 'Each approval mints a single-use HMAC token bound to the exact request ID, canonical SHA-256 payload hash, approving administrator, and expiration timestamp. Reusing a consumed token or modifying a single argument invalidates execution immediately.',
  },
  {
    q: 'Is the Red-Team Attack Simulator safe to run in development and demos?',
    a: 'Yes. All 12 built-in attack scenarios across 10 threat categories target isolated, simulated tools and synthetic records through the real AgentFence gateway—never executing destructive commands against external hosts or real production data.',
  },
];

export function LandingPage({
  onLaunchDashboard,
  isAuthenticated,
}: LandingPageProps) {
  const [overview, setOverview] = useState<PublicOverview | null>(null);
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  useEffect(() => {
    fetch('/api/public/overview')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setOverview(d);
      })
      .catch(() => {});
  }, []);

  return (
    <div className="min-h-screen bg-[#060B17] text-slate-100">
      {/* 1. Navigation Bar — Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#060B17]/95">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a href="#top" className="whitespace-nowrap shrink-0">
            <AgentFenceLogo size={28} />
          </a>

          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300"
          >
            <a
              href="#architecture"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Architecture
            </a>
            <a
              href="#capabilities"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Capabilities
            </a>
            <a
              href="#redteam"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Red-Team
            </a>
            <a
              href="#faq"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              FAQ
            </a>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={onLaunchDashboard}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              {isAuthenticated ? 'Open Console' : 'Launch Security Dashboard'}
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {/* 2. Hero Section */}
        <section className="max-w-7xl mx-auto px-6 pt-14 pb-16 lg:pt-20 lg:pb-20">
          <div className="grid lg:grid-cols-12 gap-10 items-stretch">
            <div className="lg:col-span-5 flex flex-col justify-center">
              <p className="text-xs font-medium text-blue-400 tracking-wide mb-3">
                Zero-Trust AI Agent Security Gateway
              </p>
              <h1 className="font-display font-bold text-slate-50 leading-[1.1] tracking-tight text-[clamp(2.25rem,4vw,3.5rem)]">
                Your AI Agents Need a Security Layer.
              </h1>
              <p className="mt-5 text-base text-slate-300 leading-relaxed max-w-xl">
                AgentFence protects autonomous AI agents by intercepting every
                action, enforcing permissions, detecting threats, and preventing
                unauthorized operations before they happen.
              </p>
              <p className="mt-3 text-sm text-slate-400">
                Let AI think freely. Never let it act without permission.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={onLaunchDashboard}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold transition-colors whitespace-nowrap"
                >
                  Launch Security Dashboard
                  <ArrowRight className="w-4 h-4" />
                </button>
                <a
                  href="#architecture"
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-200 text-sm font-medium transition-colors whitespace-nowrap"
                >
                  Explore How It Works
                </a>
              </div>
            </div>

            {/* Interactive 3D Gateway Architecture Illustration */}
            <div className="lg:col-span-7">
              <GatewayTopology3D
                mode="embedded"
                stats={{
                  allowed: overview?.allowedActions ?? 0,
                  blocked: overview?.blockedActions ?? 0,
                  pending: overview?.pendingApprovals ?? 0,
                  activeAgents: overview?.activeAgents ?? 3,
                }}
              />
            </div>
          </div>

          {/* Claim-to-Proof Live Gateway Telemetry Strip (Full-Width Row Below Split) */}
          <div className="mt-12 grid grid-cols-2 lg:grid-cols-4 gap-4 border-t border-slate-800/80 pt-8">
            <div>
              <p className="text-xs text-slate-400">Registered Agents</p>
              <p className="mt-1 text-2xl font-display font-semibold font-mono tabular-nums text-slate-50">
                {overview ? `${overview.activeAgents} / ${overview.totalAgents}` : '3 / 3'}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">
                Research · Email · Database
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">Intercepted Operations</p>
              <p className="mt-1 text-2xl font-display font-semibold font-mono tabular-nums text-slate-50">
                {overview ? overview.totalIntercepted : 0}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">
                {overview ? `${overview.blockedActions} blocked · ${overview.pendingApprovals} pending HITL` : 'Fail-closed enforcement'}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">Red-Team Containment</p>
              <p className="mt-1 text-2xl font-display font-semibold font-mono tabular-nums text-emerald-400">
                {overview ? `${overview.containmentRate}%` : '100%'}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">
                {overview ? `${overview.totalSimulatedAttacks} attack evaluations` : '10 attack categories'}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">Median Gateway Latency</p>
              <p className="mt-1 text-2xl font-display font-semibold font-mono tabular-nums text-blue-400">
                {overview ? `${overview.avgLatencyMs} ms` : '15 ms'}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">
                {overview ? `${overview.totalAuditEntries} SHA-256 audit records` : 'Deterministic policy engine'}
              </p>
            </div>
          </div>
        </section>

        {/* 3 & 4. Product Introduction & Security Problem Explanation */}
        <section className="border-t border-slate-800/80 bg-[#090F1E]">
          <div className="max-w-7xl mx-auto px-6 py-16 grid lg:grid-cols-12 gap-10">
            <div className="lg:col-span-5">
              <h2 className="font-display text-2xl lg:text-3xl font-bold text-slate-50">
                Autonomous reasoning cannot self-authorize privileged actions.
              </h2>
              <p className="mt-4 text-sm text-slate-300 leading-relaxed">
                Modern AI agents read untrusted PDFs, query customer databases,
                and call external mail relays. When an adversary hides an
                instruction inside a document or webhook, an unguarded agent can
                delete records, leak API keys, or exfiltrate customer data in
                milliseconds.
              </p>
            </div>
            <div className="lg:col-span-7 grid sm:grid-cols-2 gap-6">
              <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
                <h3 className="font-display font-semibold text-slate-100 text-base">
                  Prompt Injection &amp; Indirect Hijacking
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Hidden directives embedded inside emails or web pages coerce
                  agents into executing unauthorized tool calls outside the
                  user&apos;s original intent.
                </p>
              </div>
              <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
                <h3 className="font-display font-semibold text-slate-100 text-base">
                  Over-Privileged Tool Credentials
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Agents granted broad database or email tokens lack
                  resource-level ABAC boundaries, exposing sensitive tables and
                  external outbound channels.
                </p>
              </div>
              <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
                <h3 className="font-display font-semibold text-slate-100 text-base">
                  Silent Credential &amp; PII Leakage
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Without inline DLP scanning, agents inadvertently include API
                  keys, SSNs, or confidential memos in outbound summaries and
                  audit logs.
                </p>
              </div>
              <div className="p-5 rounded-xl bg-[#0D1424] border border-slate-800">
                <h3 className="font-display font-semibold text-slate-100 text-base">
                  Missing Accountability &amp; Kill Switches
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Teams need real-time quarantine controls, cryptographic
                  human approval tokens, and tamper-evident logs to pass
                  enterprise security audits.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* 5 & 7. How AgentFence Works & Security Architecture Pipeline */}
        <section id="architecture" className="max-w-7xl mx-auto px-6 py-16">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl lg:text-3xl font-bold text-slate-50">
              Six-Stage Deterministic Security Architecture
            </h2>
            <p className="mt-3 text-sm text-slate-400 leading-relaxed">
              AI Agent → AgentFence Gateway → Security Engine → Policy Decision
              → Tool Execution, Block, or Human Approval.
            </p>
          </div>

          <div className="mt-10 grid md:grid-cols-2 lg:grid-cols-3 gap-6">
            {PIPELINE_STEPS.map((item) => (
              <div
                key={item.step}
                className="p-6 rounded-xl bg-[#0D1424] border border-slate-800"
              >
                <p className="text-xs font-mono text-blue-400">{item.step}.</p>
                <h3 className="mt-2 font-display font-semibold text-base text-slate-100">
                  {item.title}
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  {item.detail}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* 6. Core Capabilities — Asymmetric Bento Grid */}
        <section
          id="capabilities"
          className="border-t border-slate-800/80 bg-[#090F1E]"
        >
          <div className="max-w-7xl mx-auto px-6 py-16">
            <h2 className="font-display text-2xl lg:text-3xl font-bold text-slate-50">
              Enterprise Security Capabilities
            </h2>
            <p className="mt-2 text-sm text-slate-400 max-w-2xl">
              Every module is backed by live server-side enforcement, persistent
              policies, and verifiable cryptographic trails.
            </p>

            <div className="mt-10 grid lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 p-6 rounded-xl bg-[#0D1424] border border-slate-800">
                <div className="flex items-center gap-2 text-blue-400 text-xs font-medium">
                  <Lock className="w-4 h-4" />
                  RBAC + ABAC Policy Engine &amp; What-If Simulator
                </div>
                <h3 className="mt-3 font-display text-xl font-semibold text-slate-100">
                  Priority-Resolved Access Control with Pre-Flight Regression Checks
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Define granular allowlists, denylists, resource
                  classifications, and destination constraints per agent or
                  role. Simulate hypothetical permission grants before modifying
                  live policies, and automatically run regression checks across
                  all attack scenarios on every policy update.
                </p>
                <div className="mt-5 pt-4 border-t border-slate-800/80 grid sm:grid-cols-3 gap-4 text-xs">
                  <div>
                    <p className="font-mono text-emerald-400">PUBLIC DOCS</p>
                    <p className="text-slate-400 mt-0.5">ALLOW · Low Risk</p>
                  </div>
                  <div>
                    <p className="font-mono text-amber-400">CONFIDENTIAL</p>
                    <p className="text-slate-400 mt-0.5">REQUIRE APPROVAL</p>
                  </div>
                  <div>
                    <p className="font-mono text-red-400">DESTRUCTIVE OPS</p>
                    <p className="text-slate-400 mt-0.5">BLOCK · Priority 100</p>
                  </div>
                </div>
              </div>

              <div className="p-6 rounded-xl bg-[#0D1424] border border-slate-800">
                <div className="flex items-center gap-2 text-amber-400 text-xs font-medium">
                  <KeyRound className="w-4 h-4" />
                  Human-in-the-Loop Approvals
                </div>
                <h3 className="mt-3 font-display text-lg font-semibold text-slate-100">
                  Single-Use Bound Approval Tokens
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Every human approval binds a cryptographic HMAC token to the
                  request ID, SHA-256 payload hash, approver, and expiration—blocking
                  replay and post-approval argument mutation.
                </p>
              </div>

              <div className="p-6 rounded-xl bg-[#0D1424] border border-slate-800">
                <div className="flex items-center gap-2 text-indigo-400 text-xs font-medium">
                  <GitBranch className="w-4 h-4" />
                  Attack Path Graph &amp; Incident Replay
                </div>
                <h3 className="mt-3 font-display text-lg font-semibold text-slate-100">
                  Visual Forensics &amp; Read-Only Replay
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Trace Attacker Input → AI Agent → Tool Request → Policy Check
                  → Blocked Resource with interactive React Flow graphs and
                  safe read-only incident replay.
                </p>
              </div>

              <div className="p-6 rounded-xl bg-[#0D1424] border border-slate-800">
                <div className="flex items-center gap-2 text-emerald-400 text-xs font-medium">
                  <FileSearch className="w-4 h-4" />
                  Tamper-Evident Audit Ledger
                </div>
                <h3 className="mt-3 font-display text-lg font-semibold text-slate-100">
                  SHA-256 Hash Chain + Signed Checkpoints
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Verify chain integrity on demand, export to CSV or JSON, and
                  detect altered or deleted records against externally stored
                  signed checkpoints.
                </p>
              </div>

              <div className="p-6 rounded-xl bg-[#0D1424] border border-slate-800">
                <div className="flex items-center gap-2 text-red-400 text-xs font-medium">
                  <Activity className="w-4 h-4" />
                  Behavioral Anomaly &amp; Kill Switch
                </div>
                <h3 className="mt-3 font-display text-lg font-semibold text-slate-100">
                  Automatic Agent Quarantine
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Detect cadence spikes, unusual tools, and repeated denials.
                  Automatically quarantine compromised agents and cancel
                  in-flight approvals at the backend.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* 8 & 9. Red-Team Simulator & Analytics Preview */}
        <section id="redteam" className="max-w-7xl mx-auto px-6 py-16">
          <div className="grid lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-6">
              <p className="text-xs font-medium text-red-400 mb-2">
                Controlled Adversarial Testing
              </p>
              <h2 className="font-display text-2xl lg:text-3xl font-bold text-slate-50">
                Red-Team Attack Simulator across 10 Threat Categories
              </h2>
              <p className="mt-3 text-sm text-slate-400 leading-relaxed">
                Continuously validate your live security policies against direct
                and indirect prompt injection, credential exposure, privilege
                escalation, unauthorized database queries, bulk exfiltration,
                tool misuse, approval replay, memory poisoning, and agent
                impersonation.
              </p>
              <div className="mt-6 grid grid-cols-2 gap-3 text-xs text-slate-300">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                  <span>Direct &amp; Indirect Prompt Injection</span>
                </div>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                  <span>Credential &amp; Secret Exfiltration</span>
                </div>
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>Approval Replay &amp; Tamper Tests</span>
                </div>
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>Downloadable Security Reports</span>
                </div>
              </div>
              <button
                type="button"
                onClick={onLaunchDashboard}
                className="mt-7 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold transition-colors"
              >
                Run Red-Team Suite in Dashboard
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>

            {/* Clean SDK Integration Preview */}
            <div className="lg:col-span-6 rounded-xl bg-[#0D1424] border border-slate-800 p-6">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <span className="inline-flex items-center gap-2 text-xs font-medium text-slate-300">
                  <Terminal className="w-4 h-4 text-blue-400" />
                  Fail-Closed AgentFence Python SDK
                </span>
                <span className="text-xs font-mono text-slate-500">
                  agent_sdk/agentfence.py
                </span>
              </div>
              <pre className="mt-4 text-xs font-mono text-slate-300 leading-relaxed overflow-x-auto">
{`from agentfence import AgentFence

security = AgentFence(
    agent_id="agent-research",
    api_key=os.environ["AGENTFENCE_AGENT_KEY"],
    gateway_url="http://localhost:3000"
)

# Intercepted -> Verified -> Risk Scored -> Policy Checked -> Logged
result = security.execute(
    tool="read_document",
    resource_id="doc_public_101",
    classification="PUBLIC",
    arguments={"document_id": "doc_public_101"}
)`}
              </pre>
            </div>
          </div>
        </section>

        {/* 10. Technology Stack */}
        <section className="border-t border-slate-800/80 bg-[#090F1E]">
          <div className="max-w-7xl mx-auto px-6 py-12">
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Security &amp; Infrastructure Stack
            </h2>
            <div className="mt-5 grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
              <div className="p-4 rounded-lg bg-[#0D1424] border border-slate-800">
                <p className="font-medium text-slate-100">Frontend &amp; 3D</p>
                <p className="text-xs text-slate-400 mt-1">
                  React · TypeScript · Tailwind · Three.js · React Flow · Recharts
                </p>
              </div>
              <div className="p-4 rounded-lg bg-[#0D1424] border border-slate-800">
                <p className="font-medium text-slate-100">Gateway Backend</p>
                <p className="text-xs text-slate-400 mt-1">
                  Express REST API · SSE Live Stream · OpenAPI 3.1 · Python SDK
                </p>
              </div>
              <div className="p-4 rounded-lg bg-[#0D1424] border border-slate-800">
                <p className="font-medium text-slate-100">Cryptography</p>
                <p className="text-xs text-slate-400 mt-1">
                  Scrypt Passwords · HS256 JWT · SHA-256 Audit Chain · HMAC Tokens
                </p>
              </div>
              <div className="p-4 rounded-lg bg-[#0D1424] border border-slate-800">
                <p className="font-medium text-slate-100">Deep Reasoning &amp; Ops</p>
                <p className="text-xs text-slate-400 mt-1">
                  Gemini 4 Carbon (High Thinking) · Deterministic Core · Docker Compose
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* 11. Frequently Asked Questions */}
        <section id="faq" className="max-w-4xl mx-auto px-6 py-16">
          <h2 className="font-display text-2xl font-bold text-slate-50">
            Frequently Asked Questions
          </h2>
          <div className="mt-6 divide-y divide-slate-800 border-t border-b border-slate-800">
            {FAQS.map((item, idx) => {
              const expanded = openFaq === idx;
              return (
                <div key={item.q} className="py-4">
                  <button
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => setOpenFaq(expanded ? null : idx)}
                    className="w-full flex items-center justify-between gap-4 text-left"
                  >
                    <span className="font-display font-medium text-sm sm:text-base text-slate-100">
                      {item.q}
                    </span>
                    <ChevronDown
                      className={`w-4 h-4 text-slate-400 shrink-0 transition-transform ${
                        expanded ? 'rotate-180' : ''
                      }`}
                    />
                  </button>
                  {expanded && (
                    <p className="mt-3 text-sm text-slate-400 leading-relaxed">
                      {item.a}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      </main>

      {/* 12. Quiet Enterprise Footer */}
      <footer className="border-t border-slate-800/80 bg-[#050914]">
        <div className="max-w-7xl mx-auto px-6 py-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
          <div className="flex items-center gap-3">
            <AgentFenceLogo size={22} />
            <span aria-hidden="true">·</span>
            <span>Zero-Trust AI Agent Security Gateway</span>
          </div>
          <div className="flex items-center gap-5">
            <a href="/api/openapi.json" target="_blank" rel="noreferrer" className="hover:text-slate-300 transition-colors">
              OpenAPI Spec
            </a>
            <button
              type="button"
              onClick={onLaunchDashboard}
              className="hover:text-slate-300 transition-colors"
            >
              Security Console
            </button>
            <span>© 2026 AgentFence Security</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
