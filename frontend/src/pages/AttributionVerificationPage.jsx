import React, { useEffect, useState } from 'react';
import { FlaskConical, Play } from 'lucide-react';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, PageHeader, fmtDateTime, fmtNum, fmtPct, outcomeTone } from '../components/UI';

export default function AttributionVerificationPage() {
  const [samples, setSamples] = useState([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [maxFeatures, setMaxFeatures] = useState(4);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const loadHistory = async () => {
    try {
      const h = await api.verificationHistory(30);
      setHistory(h.runs || []);
    } catch {
      // silent
    }
  };

  useEffect(() => {
    api.benchmarkSamples(24).then((r) => setSamples(r.samples || [])).catch(() => {});
    loadHistory();
  }, []);

  const handleRun = async () => {
    const rec = samples[selectedIdx]?.features;
    if (!rec) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.runVerification({
        record: rec,
        max_features: maxFeatures,
        magnitudes: [0.15, 0.3, 0.5],
        lime_num_samples: 400,
      });
      setResult(res);
      await loadHistory();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const m = result?.summary_metrics;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Feature Attribution Verification"
        subtitle="Experimentally verify whether XGBoost behaviour under protocol-valid controlled modifications agrees with SHAP and LIME explanations."
      />

      {error && <Banner tone="error">{error}</Banner>}

      <div className="card p-6 grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-end">
        <div className="lg:col-span-7 space-y-1.5">
          <label className="text-xs font-medium text-slate-500">Original Record (Held-Out UNSW-NB15)</label>
          <select
            className="input-dark font-mono text-xs"
            value={selectedIdx}
            onChange={(e) => setSelectedIdx(Number(e.target.value))}
          >
            {samples.map((s, idx) => (
              <option key={idx} value={idx}>
                #{idx + 1} · {s.attack_cat} (True: {s.true_label === 1 ? 'Attack' : 'Normal'}) · proto={s.features.proto} · spkts={s.features.spkts} · sbytes={s.features.sbytes}
              </option>
            ))}
          </select>
        </div>
        <div className="lg:col-span-2 space-y-1.5">
          <label className="text-xs font-medium text-slate-500">Top Features</label>
          <select className="input-dark" value={maxFeatures} onChange={(e) => setMaxFeatures(Number(e.target.value))}>
            {[3, 4, 5, 6].map((n) => <option key={n} value={n}>{n} features</option>)}
          </select>
        </div>
        <div className="lg:col-span-3">
          <button onClick={handleRun} disabled={busy || !samples.length} className="btn-primary w-full">
            <Play className="h-4 w-4" />
            {busy ? 'Running Experiments…' : 'Run Verification'}
          </button>
        </div>
      </div>

      {result && m && (
        <>
          <div className="card p-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <p className="text-xs uppercase tracking-wider text-slate-500">Verification Outcome (Experimental)</p>
              <div className="flex items-center gap-3">
                <span className="text-2xl font-bold text-slate-900">{result.outcome}</span>
                <Badge tone={outcomeTone(result.outcome)} dot>{result.original_prediction.label}</Badge>
              </div>
              <p className="text-xs text-slate-500">
                Original P(Attack): <span className="font-mono text-slate-800">{fmtPct(result.original_prediction.attack_probability, 2)}</span> ·{' '}
                {m.valid_experiments}/{m.total_experiments} protocol-valid experiments
              </p>
            </div>
            <Badge tone="amber">Experimental Records Isolated</Badge>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">Directional Consistency</p>
              <p className="text-2xl font-mono font-semibold text-slate-900 mt-1">{m.directional_consistency != null ? fmtPct(m.directional_consistency) : '—'}</p>
              <p className="text-xs text-slate-500 mt-1">{m.directional_trials} informative trials</p>
            </div>
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">Ranking Agreement ρ</p>
              <p className="text-2xl font-mono font-semibold text-sky-700 mt-1">{fmtNum(m.ranking_agreement_spearman, 3)}</p>
              <p className="text-xs text-slate-500 mt-1">|SHAP| vs mean |ΔP|</p>
            </div>
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">SHAP–LIME Overlap</p>
              <p className="text-2xl font-mono font-semibold text-emerald-700 mt-1">{fmtPct(m.shap_lime_top_k_overlap)}</p>
              <p className="text-xs text-slate-500 mt-1">Top-K shared features</p>
            </div>
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">Perturbation Stability</p>
              <p className="text-2xl font-mono font-semibold text-amber-700 mt-1">{m.perturbation_stability != null ? fmtPct(m.perturbation_stability) : '—'}</p>
              <p className="text-xs text-slate-500 mt-1">Repeated-magnitude consistency</p>
            </div>
          </div>

          <Banner tone="info" title="Scientific Methodology Note">
            {result.methodology_note}
          </Banner>

          <div className="card overflow-hidden">
            <div className="p-6 border-b border-slate-200">
              <h3 className="text-base font-semibold text-slate-900">Controlled Perturbation Trials ({result.experiments.length})</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50">
                    <th className="th">Feature</th>
                    <th className="th">Dir</th>
                    <th className="th">Original → Modified</th>
                    <th className="th">Constraint</th>
                    <th className="th">Orig P → Mod P</th>
                    <th className="th">Δ Prob</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {result.experiments.map((e, i) => (
                    <tr key={i} className="hover:bg-slate-50/80">
                      <td className="td font-mono text-xs text-sky-800">{e.target_feature}</td>
                      <td className="td text-xs capitalize">{e.direction}</td>
                      <td className="td font-mono text-xs">{Number(e.original_value).toFixed(2)} → {Number(e.modified_value).toFixed(2)}</td>
                      <td className="td"><Badge tone={outcomeTone(e.constraint_status)}>{e.constraint_status}</Badge></td>
                      <td className="td font-mono text-xs">
                        {fmtPct(e.original_prediction.attack_probability, 2)} → {e.modified_prediction ? fmtPct(e.modified_prediction.attack_probability, 2) : 'REJECTED'}
                      </td>
                      <td className="td font-mono text-xs">
                        {e.probability_difference != null ? (e.probability_difference >= 0 ? `+${e.probability_difference.toFixed(4)}` : e.probability_difference.toFixed(4)) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* History */}
      <div className="card overflow-hidden">
        <div className="p-6 border-b border-slate-200">
          <h3 className="text-base font-semibold text-slate-900">Verification History ({history.length})</h3>
        </div>
        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50">
                  <th className="th">Timestamp</th>
                  <th className="th">Outcome</th>
                  <th className="th">Label</th>
                  <th className="th">Valid / Total</th>
                  <th className="th">Dir. Consistency</th>
                  <th className="th">SHAP-LIME</th>
                  <th className="th">Stability</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {history.map((r) => (
                  <tr key={r.verification_id} className="hover:bg-slate-50/80">
                    <td className="td text-xs font-mono text-slate-500">{fmtDateTime(r.created_at)}</td>
                    <td className="td"><Badge tone={outcomeTone(r.outcome)}>{r.outcome}</Badge></td>
                    <td className="td text-xs">{r.original_label}</td>
                    <td className="td font-mono text-xs">{r.valid_experiments}/{r.total_experiments}</td>
                    <td className="td font-mono text-xs">{r.directional_consistency != null ? fmtPct(r.directional_consistency) : '—'}</td>
                    <td className="td font-mono text-xs">{r.shap_lime_top_k_overlap != null ? fmtPct(r.shap_lime_top_k_overlap) : '—'}</td>
                    <td className="td font-mono text-xs">{r.perturbation_stability != null ? fmtPct(r.perturbation_stability) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6">
            <EmptyState icon={FlaskConical} title="No verification runs yet" description="Click Run Verification above to experimentally test SHAP/LIME consistency." />
          </div>
        )}
      </div>
    </div>
  );
}

