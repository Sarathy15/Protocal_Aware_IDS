import React, { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Radio,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, LoadingState, PageHeader, StatCard, fmtPct, outcomeTone } from '../components/UI';

const CHART_TOOLTIP = {
  contentStyle: {
    backgroundColor: '#ffffff',
    borderColor: '#e2e8f0',
    borderRadius: '12px',
    fontSize: '12px',
    color: '#0f172a',
    boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.12)',
  },
};

export default function OverviewPage({ onNavigate, liveTick }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState(null);

  const load = async () => {
    try {
      setErr(null);
      const res = await api.overview();
      setData(res);
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [liveTick]);

  if (loading && !data) return <LoadingState label="Loading system telemetry…" />;
  if (err && !data) return <Banner tone="error" title="Backend unreachable">{err}</Banner>;

  const detectionBreakdown = [
    { name: 'Normal', value: data?.normal_count || 0, color: '#059669' },
    { name: 'Attack', value: data?.attack_count || 0, color: '#e11d48' },
    { name: 'Unsupported', value: data?.unsupported_count || 0, color: '#d97706' },
  ];
  const hasDetections = detectionBreakdown.some((d) => d.value > 0);
  const modelMetrics = data?.model?.metrics;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Overview"
        subtitle="Real-time telemetry, XGBoost detection metrics, and attribution verification status sourced directly from the backend."
        actions={
          <>
            <button onClick={load} className="btn-secondary">
              <RefreshCw className="h-4 w-4" />
              Refresh
            </button>
            <button onClick={() => onNavigate('live')} className="btn-primary">
              <Radio className="h-4 w-4" />
              Live Monitoring
            </button>
          </>
        }
      />

      {!data?.model?.loaded && (
        <Banner tone="warn" title="Model artifacts not loaded">
          Train or place <code>xgboost_ids.joblib</code> and <code>preprocessor.joblib</code> in{' '}
          <code>backend/models_storage/</code> to enable live scoring and explanations.
        </Banner>
      )}

      {/* Primary KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Processed Events"
          value={data?.total_events ?? 0}
          hint={data?.monitoring_active ? 'Sensors & tailers active' : 'Standby mode'}
          icon={Activity}
          tone="cyan"
        />
        <StatCard
          label="Normal Traffic"
          value={data?.normal_count ?? 0}
          hint="Classified benign by XGBoost"
          icon={ShieldCheck}
          tone="emerald"
        />
        <StatCard
          label="Suspicious Detections"
          value={data?.attack_count ?? 0}
          hint={`${data?.unsupported_count ?? 0} unsupported records`}
          icon={ShieldAlert}
          tone="rose"
        />
        <StatCard
          label="Verification Runs"
          value={data?.verification_runs ?? 0}
          hint={`${data?.verified_runs ?? 0} verified outcomes`}
          icon={FlaskConical}
          tone="amber"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="card p-6 lg:col-span-2 flex flex-col">
          <div className="flex items-center justify-between mb-5">
            <div>
              <h2 className="text-lg font-bold text-slate-900">Protocol Distribution</h2>
              <p className="text-xs text-slate-500">Aggregated from stored network events</p>
            </div>
            <Badge tone="cyan">Real DB Counts</Badge>
          </div>
          {data?.protocol_distribution?.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.protocol_distribution} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis dataKey="protocol" stroke="#475569" fontSize={12} fontWeight={600} tickLine={false} axisLine={false} />
                  <YAxis stroke="#475569" fontSize={12} fontWeight={600} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip {...CHART_TOOLTIP} cursor={{ fill: '#f1f5f9' }} />
                  <Bar dataKey="count" fill="#0284c7" radius={[8, 8, 0, 0]} maxBarSize={56} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              icon={Activity}
              title="No captured traffic yet"
              description="Start monitoring, replay Zeek/Suricata JSON logs in Live Monitoring, or score benchmark records in Threat Detection."
              action={
                <button onClick={() => onNavigate('live')} className="btn-secondary">
                  Open Live Monitoring
                </button>
              }
            />
          )}
        </div>

        <div className="card p-6 flex flex-col">
          <div className="mb-5">
            <h2 className="text-lg font-bold text-slate-900">Detection Breakdown</h2>
            <p className="text-xs text-slate-500">Model classifications to date</p>
          </div>
          {hasDetections ? (
            <div className="flex-1 flex flex-col justify-between">
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={detectionBreakdown.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={56}
                      outerRadius={84}
                      paddingAngle={3}
                      stroke="#ffffff"
                      strokeWidth={3}
                    >
                      {detectionBreakdown.filter((d) => d.value > 0).map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip {...CHART_TOOLTIP} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="grid grid-cols-3 gap-2 pt-2">
                {detectionBreakdown.map((item) => (
                  <div key={item.name} className="card-muted p-2.5 text-center">
                <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">{item.name}</p>
                    <div className="text-sm font-extrabold font-mono text-slate-900">{item.value}</div>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <EmptyState
              icon={ShieldCheck}
              title="No detections recorded"
              description="Run single or batch predictions in Threat Detection to populate classification stats."
            />
          )}
        </div>
      </div>

      {/* Model Card & Recent Events */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="card p-6 space-y-5">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-3">
              <div className="rounded-xl border border-sky-200 bg-sky-50 p-2.5 text-sky-700">
                <Cpu className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-900">Active Model</h2>
                <p className="text-xs text-slate-500 truncate">
                  {data?.model?.loaded ? `${data.model.model_name} v${data.model.model_version}` : 'Unavailable'}
                </p>
              </div>
            </div>
            <Badge tone={data?.model?.loaded ? 'emerald' : 'amber'}>
              {data?.model?.loaded ? 'Ready' : 'Missing'}
            </Badge>
          </div>

          {data?.model?.loaded && modelMetrics ? (
            <div className="space-y-4">
              <p className="text-xs text-slate-500 leading-relaxed">
                Dataset: <span className="text-slate-800">{data.model.dataset_name}</span>
              </p>
              <div className="grid grid-cols-2 gap-3">
                {[
                  ['Accuracy', fmtPct(modelMetrics.accuracy)],
                  ['F1-Score', fmtPct(modelMetrics.f1_score)],
                  ['ROC-AUC', modelMetrics.roc_auc != null ? Number(modelMetrics.roc_auc).toFixed(4) : '—'],
                  ['Recall', fmtPct(modelMetrics.recall)],
                ].map(([k, v]) => (
                  <div key={k} className="card-muted px-3.5 py-2.5">
                    <p className="text-[11px] text-slate-500">{k}</p>
                    <p className="text-base font-semibold font-mono text-slate-900">{v}</p>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-500">
                Held-out test support: {modelMetrics.support?.toLocaleString()} records. Probabilities are raw scores until calibrated.
              </p>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Model metadata will appear after training completes.</p>
          )}
        </div>

        <div className="card p-6 xl:col-span-2 overflow-hidden">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Recent Security Events</h2>
              <p className="text-xs text-slate-500">Latest normalized Zeek &amp; Suricata records</p>
            </div>
            <button onClick={() => onNavigate('history')} className="text-xs font-medium text-sky-600 hover:text-sky-700">
              View all →
            </button>
          </div>
          {data?.recent_events?.length > 0 ? (
            <div className="overflow-x-auto -mx-6">
              <table className="w-full">
                <thead>
                  <tr className="border-y border-slate-200 bg-slate-50">
                    <th className="th">Source</th>
                    <th className="th">Source IP</th>
                    <th className="th">Destination IP</th>
                    <th className="th">Proto</th>
                    <th className="th">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {data.recent_events.slice(0, 6).map((ev) => (
                    <tr key={ev.event_id} className="hover:bg-slate-50/80 transition">
                      <td className="td">
                        <Badge tone="cyan">{ev.source}</Badge>
                      </td>
                      <td className="td font-mono text-xs">{ev.src_ip}</td>
                      <td className="td font-mono text-xs">{ev.dst_ip}</td>
                      <td className="td uppercase text-xs text-slate-700">{ev.protocol}</td>
                      <td className="td">
                        <Badge tone={outcomeTone(ev.label)}>{ev.label}</Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              icon={Radio}
              title="No recent events"
              description="Ingest genuine Zeek or Suricata logs to populate the live timeline."
            />
          )}
        </div>
      </div>
    </div>
  );
}

