/**
 * @fileoverview Primary Compliance & Drift Monitoring Dashboard.
 * Displays real-time PCI DSS 4.0.1 / NIST SP 800-171 control posture,
 * active drift alerts, and cryptographic hash-chain audit verification.
 */

import React, { useEffect, useState } from 'react';
import { ShieldCheck, AlertTriangle, Lock, RefreshCw, Download, CheckCircle2 } from 'lucide-react';
import { computeRecordHash, verifyHashChain } from './lib/hashChain';
import { isSupabaseConfigured, supabase } from './lib/supabaseClient';
import type { ChainVerificationResult, TelemetryEvidenceRecord } from './types/compliance';

/**
 * Generates deterministic sample records when running locally before Supabase keys are added.
 */
async function buildSampleEvidenceChain(): Promise<TelemetryEvidenceRecord[]> {
  const orgId = '00000000-0000-4000-8000-000000000001';
  const r1Base = {
    prev_hash: 'GENESIS',
    id: '11111111-1111-4111-8111-111111111111',
    org_id: orgId,
    asset_id: 'cde-edge-gateway-01',
    control_id: 'PCI-4.2.1',
    status: 'PASS' as const,
    payload: { tls_min_version: '1.3', weak_ciphers_enabled: false },
  };
  const r1Hash = await computeRecordHash(r1Base);

  const r2Base = {
    prev_hash: r1Hash,
    id: '22222222-2222-4222-8222-222222222222',
    org_id: orgId,
    asset_id: 'cde-db-primary-01',
    control_id: 'PCI-11.5.2',
    status: 'CRITICAL_DRIFT' as const,
    payload: { fim_daemon_active: false, drift_reason: 'aide.service stopped unexpectedly' },
  };
  const r2Hash = await computeRecordHash(r2Base);

  return [
    {
      ...r1Base,
      source: 'linux-cis-agent',
      framework: 'PCI-DSS-4.0.1',
      record_hash: r1Hash,
      created_at: new Date(Date.now() - 3600_000).toISOString(),
    },
    {
      ...r2Base,
      source: 'linux-cis-agent',
      framework: 'PCI-DSS-4.0.1',
      record_hash: r2Hash,
      created_at: new Date().toISOString(),
    },
  ];
}

export default function App() {
  const [records, setRecords] = useState<TelemetryEvidenceRecord[]>([]);
  const [chainStatus, setChainStatus] = useState<ChainVerificationResult | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    async function loadTelemetry() {
      setLoading(true);
      if (isSupabaseConfigured && supabase) {
        const { data, error } = await supabase
          .from('telemetry_events')
          .select('*')
          .order('created_at', { ascending: true })
          .limit(200);

        if (!error && data && active) {
          const typed = data as TelemetryEvidenceRecord[];
          setRecords(typed);
          setChainStatus(await verifyHashChain(typed));
          setLoading(false);
          return;
        }
      }

      const sample = await buildSampleEvidenceChain();
      if (active) {
        setRecords(sample);
        setChainStatus(await verifyHashChain(sample));
        setLoading(false);
      }
    }

    loadTelemetry();
    return () => {
      active = false;
    };
  }, []);

  const driftCount = records.filter((r) => r.status !== 'PASS').length;

  function exportAuditBundle() {
    const bundle = {
      exported_at: new Date().toISOString(),
      standard: 'PCI-DSS-4.0.1 / NIST-SP-800-171',
      chain_verification: chainStatus,
      evidence_records: records,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `compliance-audit-evidence-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 md:p-10">
      <div className="max-w-6xl mx-auto space-y-8">
        {/* Header */}
        <header className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-6">
          <div>
            <div className="flex items-center gap-2 text-emerald-400 text-sm font-medium mb-1">
              <ShieldCheck className="w-4 h-4" />
              <span>PCI DSS 4.0.1 &bull; NIST SP 800-171 Continuous Compliance</span>
            </div>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight">
              Compliance &amp; Configuration Drift Monitor
            </h1>
          </div>

          <div className="flex items-center gap-3">
            <span
              className={`px-3 py-1.5 rounded-full text-xs font-semibold border ${
                isSupabaseConfigured
                  ? 'bg-emerald-950/60 text-emerald-300 border-emerald-700'
                  : 'bg-amber-950/60 text-amber-300 border-amber-700'
              }`}
            >
              {isSupabaseConfigured ? 'Supabase Live Connected' : 'Local Verification Mode'}
            </span>
            <button
              onClick={exportAuditBundle}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm font-medium border border-slate-700 transition"
            >
              <Download className="w-4 h-4" />
              Export Audit JSON
            </button>
          </div>
        </header>

        {/* KPI Summary */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
            <div className="text-slate-400 text-xs uppercase tracking-wider mb-1">
              Audit Chain Integrity (Req 10.3.4)
            </div>
            <div className="flex items-center gap-2 mt-2">
              {chainStatus?.valid ? (
                <>
                  <Lock className="w-5 h-5 text-emerald-400" />
                  <span className="text-lg font-semibold text-emerald-400">
                    Verified ({chainStatus.checkedCount} blocks)
                  </span>
                </>
              ) : (
                <>
                  <AlertTriangle className="w-5 h-5 text-rose-400" />
                  <span className="text-lg font-semibold text-rose-400">Chain Integrity Alert</span>
                </>
              )}
            </div>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
            <div className="text-slate-400 text-xs uppercase tracking-wider mb-1">
              Active Drift Findings
            </div>
            <div className="text-2xl font-bold mt-1 text-amber-400">{driftCount}</div>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
            <div className="text-slate-400 text-xs uppercase tracking-wider mb-1">
              Monitored Evidence Events
            </div>
            <div className="text-2xl font-bold mt-1 text-slate-100">{records.length}</div>
          </div>
        </section>

        {/* Telemetry Feed */}
        <section className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="font-semibold text-base">Immutable Telemetry &amp; Drift Ledger</h2>
            {loading && <RefreshCw className="w-4 h-4 animate-spin text-slate-400" />}
          </div>

          <div className="divide-y divide-slate-800">
            {records.map((rec) => (
              <div key={rec.id} className="p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-sky-300">
                      {rec.control_id}
                    </span>
                    <span className="font-semibold text-slate-100">{rec.asset_id}</span>
                    <span className="text-xs text-slate-500">via {rec.source}</span>
                  </div>
                  <pre className="text-xs text-slate-400 font-mono overflow-x-auto">
                    {JSON.stringify(rec.payload)}
                  </pre>
                  <div className="text-[11px] font-mono text-slate-500 truncate max-w-xl">
                    SHA-256: {rec.record_hash}
                  </div>
                </div>

                <div>
                  {rec.status === 'PASS' ? (
                    <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-950 text-emerald-300 border border-emerald-800">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      PASS
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-rose-950 text-rose-300 border border-rose-800">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      {rec.status}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
