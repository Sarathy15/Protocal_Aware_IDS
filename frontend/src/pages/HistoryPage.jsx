import React, { useEffect, useState } from 'react';
import { History } from 'lucide-react';
import { api } from '../services/api';
import { Badge, EmptyState, PageHeader, fmtDateTime, fmtPct, outcomeTone } from '../components/UI';

const TABS = [
  { id: 'events', label: 'Network Events' },
  { id: 'detections', label: 'Detections' },
  { id: 'verifications', label: 'Verifications' },
  { id: 'intel', label: 'Threat Intel' },
];

export default function HistoryPage() {
  const [tab, setTab] = useState('events');
  const [rows, setRows] = useState([]);
  const [search, setSearch] = useState('');

  useEffect(() => {
    const load = async () => {
      try {
        if (tab === 'events') setRows((await api.networkEvents({ limit: 100, search })).events || []);
        else if (tab === 'detections') setRows((await api.detectionHistory({ limit: 100 })).detections || []);
        else if (tab === 'verifications') setRows((await api.verificationHistory(100)).runs || []);
        else setRows((await api.threatHistory(100)).history || []);
      } catch {
        setRows([]);
      }
    };
    load();
  }, [tab]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Historical Analysis"
        subtitle="Audit stored network events, XGBoost predictions, attribution verification runs, and threat intelligence lookups."
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {TABS.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={tab === t.id ? 'btn-primary' : 'btn-secondary'}
            >
              {t.label}
            </button>
          ))}
        </div>
        {tab === 'events' && (
          <input
            className="input-dark sm:w-64"
            placeholder="Search IP…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && api.networkEvents({ limit: 100, search }).then((r) => setRows(r.events || []))}
          />
        )}
      </div>

      <div className="card overflow-hidden">
        {rows.length === 0 ? (
          <div className="p-6"><EmptyState icon={History} title={`No ${tab} records found`} /></div>
        ) : (
          <div className="overflow-x-auto">
            {tab === 'events' && (
              <table className="w-full">
                <thead><tr className="border-b border-slate-200 bg-slate-50"><th className="th">Time</th><th className="th">Source</th><th className="th">Src IP</th><th className="th">Dst IP</th><th className="th">Proto</th><th className="th">Status</th></tr></thead>
                <tbody className="divide-y divide-slate-200">
                  {rows.map((r) => (
                    <tr key={r.event_id}><td className="td font-mono text-xs text-slate-500">{fmtDateTime(r.timestamp)}</td><td className="td"><Badge tone="cyan">{r.source}</Badge></td><td className="td font-mono text-xs">{r.src_ip}</td><td className="td font-mono text-xs">{r.dst_ip}</td><td className="td uppercase text-xs">{r.protocol}</td><td className="td"><Badge tone={outcomeTone(r.detection?.label)}>{r.detection?.label || r.processing_status}</Badge></td></tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'detections' && (
              <table className="w-full">
                <thead><tr className="border-b border-slate-200 bg-slate-50"><th className="th">Time</th><th className="th">Source</th><th className="th">Label</th><th className="th">Attack Prob</th><th className="th">Proto</th></tr></thead>
                <tbody className="divide-y divide-slate-200">
                  {rows.map((r) => (
                    <tr key={r.detection_id}><td className="td font-mono text-xs text-slate-500">{fmtDateTime(r.created_at)}</td><td className="td"><Badge tone="slate">{r.source}</Badge></td><td className="td"><Badge tone={outcomeTone(r.label)}>{r.label}</Badge></td><td className="td font-mono text-xs">{r.attack_probability != null ? fmtPct(r.attack_probability, 2) : '—'}</td><td className="td uppercase text-xs">{r.input_features?.proto || '—'}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'verifications' && (
              <table className="w-full">
                <thead><tr className="border-b border-slate-200 bg-slate-50"><th className="th">Time</th><th className="th">Outcome</th><th className="th">Valid/Total</th><th className="th">Dir Cons</th><th className="th">Overlap</th></tr></thead>
                <tbody className="divide-y divide-slate-200">
                  {rows.map((r) => (
                    <tr key={r.verification_id}><td className="td font-mono text-xs text-slate-500">{fmtDateTime(r.created_at)}</td><td className="td"><Badge tone={outcomeTone(r.outcome)}>{r.outcome}</Badge></td><td className="td font-mono text-xs">{r.valid_experiments}/{r.total_experiments}</td><td className="td font-mono text-xs">{r.directional_consistency != null ? fmtPct(r.directional_consistency) : '—'}</td><td className="td font-mono text-xs">{r.shap_lime_top_k_overlap != null ? fmtPct(r.shap_lime_top_k_overlap) : '—'}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'intel' && (
              <table className="w-full">
                <thead><tr className="border-b border-slate-200 bg-slate-50"><th className="th">Time</th><th className="th">Indicator</th><th className="th">Provider</th><th className="th">Status</th><th className="th">Summary</th></tr></thead>
                <tbody className="divide-y divide-slate-200">
                  {rows.map((r) => (
                    <tr key={r.id}><td className="td font-mono text-xs text-slate-500">{fmtDateTime(r.looked_up_at)}</td><td className="td font-mono text-xs">{r.indicator}</td><td className="td uppercase text-xs">{r.provider}</td><td className="td"><Badge tone={r.status === 'ok' ? 'emerald' : 'slate'}>{r.status}</Badge></td><td className="td text-xs text-slate-500 max-w-md truncate">{r.reputation_summary || '—'}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

