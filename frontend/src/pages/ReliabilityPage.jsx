import React, { useEffect, useState } from 'react';
import { Gauge, RefreshCw } from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, LoadingState, PageHeader, fmtNum, fmtPct, outcomeTone } from '../components/UI';

const TOOLTIP_STYLE = {
  contentStyle: {
    backgroundColor: '#ffffff',
    borderColor: '#e2e8f0',
    borderRadius: '12px',
    fontSize: '12px',
    color: '#0f172a',
    boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.12)',
  },
};

export default function ReliabilityPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const load = async () => {
    try {
      setError(null);
      setData(await api.reliabilityMetrics());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSaveSnapshot = async () => {
    setBusy(true);
    try {
      setData(await api.analyzeReliability());
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <LoadingState label="Computing prediction & explanation reliability…" />;
  if (error) return <Banner tone="error">{error}</Banner>;

  const pred = data?.prediction_reliability || {};
  const exp = data?.explanation_reliability || {};
  const pm = pred.metrics || {};
  const cm = pred.calibration || {};

  return (
    <div className="space-y-6">
      <PageHeader
        title="Reliability Assessment"
        subtitle="Prediction reliability and explanation reliability are evaluated independently so high classification accuracy never masks unstable explanations."
        actions={
          <button onClick={handleSaveSnapshot} disabled={busy} className="btn-primary">
            <RefreshCw className={`h-4 w-4 ${busy ? 'animate-spin' : ''}`} />
            Recompute &amp; Save Snapshot
          </button>
        }
      />

      <Banner tone="info">{data?.separation_note}</Banner>

      {/* Prediction Reliability */}
      <div className="card p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Prediction Reliability</h2>
            <p className="text-xs text-slate-500">Held-out UNSW-NB15 test evaluation ({pm.support?.toLocaleString() || '—'} records)</p>
          </div>
          <Badge tone={outcomeTone(pred.status)} dot>Status: {pred.status}</Badge>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[
            ['Accuracy', fmtPct(pm.accuracy, 2)],
            ['Precision', fmtPct(pm.precision, 2)],
            ['Recall', fmtPct(pm.recall, 2)],
            ['F1-Score', fmtPct(pm.f1_score, 2)],
            ['Brier Score', fmtNum(cm.brier_score, 4)],
            ['ECE', fmtNum(cm.expected_calibration_error, 4)],
          ].map(([k, v]) => (
            <div key={k} className="card-muted p-4">
              <p className="text-[11px] uppercase text-slate-500">{k}</p>
              <p className="text-lg font-mono font-semibold text-slate-900 mt-1">{v}</p>
            </div>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="card-muted p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">Reliability Diagram (Calibration)</h3>
            {cm.reliability_diagram?.length > 0 ? (
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={cm.reliability_diagram} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="mean_predicted_prob" type="number" domain={[0, 1]} stroke="#475569" fontSize={11} />
                    <YAxis domain={[0, 1]} stroke="#475569" fontSize={11} />
                    <Tooltip {...TOOLTIP_STYLE} />
                    <ReferenceLine segment={[{ x: 0, y: 0 }, { x: 1, y: 1 }]} stroke="#94a3b8" strokeDasharray="4 4" />
                    <Line type="monotone" dataKey="observed_frequency" name="Observed Freq" stroke="#0284c7" strokeWidth={2.5} dot={{ r: 4 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <EmptyState icon={Gauge} title="No calibration curve available" />
            )}
          </div>

          <div className="card-muted p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">ROC Curve (AUC = {fmtNum(pm.roc_auc, 4)})</h3>
            {pm.roc_curve?.length > 0 ? (
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={pm.roc_curve} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="fpr" type="number" domain={[0, 1]} stroke="#475569" fontSize={11} />
                    <YAxis domain={[0, 1]} stroke="#475569" fontSize={11} />
                    <Tooltip {...TOOLTIP_STYLE} />
                    <ReferenceLine segment={[{ x: 0, y: 0 }, { x: 1, y: 1 }]} stroke="#94a3b8" strokeDasharray="4 4" />
                    <Line type="monotone" dataKey="tpr" name="TPR" stroke="#059669" strokeWidth={2.5} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <EmptyState icon={Gauge} title="No ROC curve available" />
            )}
          </div>
        </div>

        {(pred.limitations?.length > 0 || pred.recommendations?.length > 0) && (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
            <div className="card-muted p-4 space-y-1.5">
              <p className="font-semibold text-amber-700 uppercase">Limitations</p>
              <ul className="list-disc list-inside text-slate-700 space-y-1">
                {(pred.limitations || []).map((l, i) => <li key={i}>{l}</li>)}
              </ul>
            </div>
            <div className="card-muted p-4 space-y-1.5">
              <p className="font-semibold text-sky-700 uppercase">Recommendations</p>
              <ul className="list-disc list-inside text-slate-700 space-y-1">
                {(pred.recommendations || []).map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>
        )}
      </div>

      {/* Explanation Reliability */}
      <div className="card p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Explanation Reliability</h2>
            <p className="text-xs text-slate-500">Aggregated strictly from stored attribution verification runs</p>
          </div>
          <Badge tone={outcomeTone(exp.status)} dot>Status: {exp.status}</Badge>
        </div>

        <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
          {[
            ['Total Runs', exp.total_verification_runs ?? 0],
            ['Verified Rate', exp.verified_rate != null ? fmtPct(exp.verified_rate) : '—'],
            ['Mean Dir. Cons.', exp.mean_directional_consistency != null ? fmtPct(exp.mean_directional_consistency) : '—'],
            ['Mean SHAP–LIME', exp.mean_shap_lime_overlap != null ? fmtPct(exp.mean_shap_lime_overlap) : '—'],
            ['Mean Stability', exp.mean_perturbation_stability != null ? fmtPct(exp.mean_perturbation_stability) : '—'],
          ].map(([k, v]) => (
            <div key={k} className="card-muted p-4">
              <p className="text-[11px] uppercase text-slate-500">{k}</p>
              <p className="text-lg font-mono font-semibold text-slate-900 mt-1">{v}</p>
            </div>
          ))}
        </div>

        {(exp.limitations?.length > 0 || exp.recommendations?.length > 0) && (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
            <div className="card-muted p-4 space-y-1.5">
              <p className="font-semibold text-amber-700 uppercase">Limitations</p>
              <ul className="list-disc list-inside text-slate-700 space-y-1">
                {(exp.limitations || []).map((l, i) => <li key={i}>{l}</li>)}
              </ul>
            </div>
            <div className="card-muted p-4 space-y-1.5">
              <p className="font-semibold text-sky-700 uppercase">Recommendations</p>
              <ul className="list-disc list-inside text-slate-700 space-y-1">
                {(exp.recommendations || []).map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

