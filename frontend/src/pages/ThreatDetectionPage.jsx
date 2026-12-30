import React, { useEffect, useState } from 'react';
import { Layers, Play, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, PageHeader, fmtDateTime, fmtPct, outcomeTone } from '../components/UI';

const DEFAULT_RECORD = {
  dur: 0.45,
  spkts: 10,
  dpkts: 8,
  sbytes: 820,
  dbytes: 1640,
  rate: 37.777,
  sload: 14577.78,
  dload: 29155.56,
  smean: 82,
  dmean: 205,
  proto: 'tcp',
  service: 'http',
  state: 'FIN',
};

export default function ThreatDetectionPage() {
  const [samples, setSamples] = useState([]);
  const [recordJson, setRecordJson] = useState(JSON.stringify(DEFAULT_RECORD, null, 2));
  const [result, setResult] = useState(null);
  const [batchResult, setBatchResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [filterLabel, setFilterLabel] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const loadHistory = async (lbl = filterLabel) => {
    try {
      const h = await api.detectionHistory({ limit: 50, label: lbl });
      setHistory(h.detections || []);
    } catch {
      // silent
    }
  };

  useEffect(() => {
    api.benchmarkSamples(24).then((r) => setSamples(r.samples || [])).catch(() => {});
    loadHistory();
  }, []);

  const handlePredict = async () => {
    setBusy(true);
    setError(null);
    try {
      const parsed = JSON.parse(recordJson);
      const res = await api.predict(parsed, 'manual');
      setResult(res);
      await loadHistory();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleBatchSamples = async () => {
    if (!samples.length) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.predictBatch(samples.map((s) => s.features), 'benchmark');
      setBatchResult(res);
      await loadHistory();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Detection Engine"
        subtitle="Score individual network flow records or real held-out UNSW-NB15 benchmark batches using the trained XGBoost pipeline."
        actions={
          <button onClick={handleBatchSamples} disabled={busy || !samples.length} className="btn-secondary">
            <Layers className="h-4 w-4" />
            Score {samples.length} Held-Out Records
          </button>
        }
      />

      {error && <Banner tone="error" title="Detection Error">{error}</Banner>}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-900">Single-Record Inference</h2>
            {samples.length > 0 && (
              <div className="flex gap-2">
                <button
                  onClick={() => {
                    const normal = samples.find((s) => s.true_label === 0);
                    if (normal) setRecordJson(JSON.stringify(normal.features, null, 2));
                  }}
                  className="text-xs px-2.5 py-1 rounded-lg border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                >
                  Load Real Normal
                </button>
                <button
                  onClick={() => {
                    const atk = samples.find((s) => s.true_label === 1);
                    if (atk) setRecordJson(JSON.stringify(atk.features, null, 2));
                  }}
                  className="text-xs px-2.5 py-1 rounded-lg border border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100"
                >
                  Load Real Attack
                </button>
              </div>
            )}
          </div>
          <textarea
            rows={12}
            className="input-dark font-mono text-xs leading-relaxed"
            value={recordJson}
            onChange={(e) => setRecordJson(e.target.value)}
          />
          <button onClick={handlePredict} disabled={busy} className="btn-primary w-full">
            <Play className="h-4 w-4" />
            Run XGBoost Prediction
          </button>
        </div>

        <div className="card p-6 space-y-5 flex flex-col">
          <h2 className="text-base font-semibold text-slate-900">Prediction Result</h2>
          {result ? (
            <div className="space-y-4">
              <div className="card-muted p-5 flex items-center justify-between">
                <div>
                  <p className="text-xs uppercase tracking-wider text-slate-500">Predicted Class</p>
                  <p className="text-2xl font-bold text-slate-900 mt-1">{result.label}</p>
                </div>
                <Badge tone={outcomeTone(result.label)} dot>
                  {result.compatible ? 'Compatible' : 'Unsupported'}
                </Badge>
              </div>

              {result.prediction ? (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-3">
                    <div className="card-muted p-4">
                      <p className="text-xs text-slate-500">Attack Probability (Raw)</p>
                      <p className="text-xl font-mono font-semibold text-rose-700">
                        {fmtPct(result.prediction.attack_probability, 2)}
                      </p>
                    </div>
                    <div className="card-muted p-4">
                      <p className="text-xs text-slate-500">Normal Probability (Raw)</p>
                      <p className="text-xl font-mono font-semibold text-emerald-700">
                        {fmtPct(result.prediction.normal_probability, 2)}
                      </p>
                    </div>
                  </div>
                  <div className="h-2.5 w-full rounded-full bg-slate-100 overflow-hidden border border-slate-200">
                    <div
                      className={`h-full transition-all ${result.prediction.attack_probability >= result.prediction.decision_threshold ? 'bg-rose-500' : 'bg-emerald-500'}`}
                      style={{ width: `${Math.min(100, result.prediction.attack_probability * 100)}%` }}
                    />
                  </div>
                  <p className="text-xs text-slate-500">
                    Model: <span className="font-mono text-slate-800">{result.prediction.model_name} v{result.prediction.model_version}</span> · Threshold: {result.prediction.decision_threshold}. Raw score is not claimed calibrated without reliability evaluation.
                  </p>
                </div>
              ) : (
                <Banner tone="warn" title="Unsupported Feature Schema">
                  {result.reason}
                </Banner>
              )}
            </div>
          ) : (
            <EmptyState
              icon={ShieldAlert}
              title="Ready to analyze"
              description="Load a real held-out UNSW-NB15 record or paste custom flow features, then click Run XGBoost Prediction."
            />
          )}

          {batchResult && (
            <div className="card-muted p-4 grid grid-cols-4 gap-2 text-center mt-auto">
              <div><p className="text-[11px] text-slate-500">Total</p><p className="font-mono font-semibold text-slate-900">{batchResult.total}</p></div>
              <div><p className="text-[11px] text-slate-500">Normal</p><p className="font-mono font-semibold text-emerald-700">{batchResult.normal_count}</p></div>
              <div><p className="text-[11px] text-slate-500">Attack</p><p className="font-mono font-semibold text-rose-700">{batchResult.attack_count}</p></div>
              <div><p className="text-[11px] text-slate-500">Unsupp.</p><p className="font-mono font-semibold text-amber-700">{batchResult.unsupported_count}</p></div>
            </div>
          )}
        </div>
      </div>

      {/* History Table */}
      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 p-6 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">Detection History</h2>
          <select
            className="input-dark w-44"
            value={filterLabel}
            onChange={(e) => {
              setFilterLabel(e.target.value);
              loadHistory(e.target.value);
            }}
          >
            <option value="">All Labels</option>
            <option value="Attack">Attack</option>
            <option value="Normal">Normal</option>
            <option value="Unsupported">Unsupported</option>
          </select>
        </div>
        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50">
                  <th className="th">Time</th>
                  <th className="th">Source</th>
                  <th className="th">Label</th>
                  <th className="th">Attack Prob</th>
                  <th className="th">Proto</th>
                  <th className="th">Model</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {history.slice(0, 25).map((d) => (
                  <tr key={d.detection_id} className="hover:bg-slate-50/80">
                    <td className="td text-xs font-mono text-slate-500">{fmtDateTime(d.created_at)}</td>
                    <td className="td"><Badge tone="slate">{d.source}</Badge></td>
                    <td className="td"><Badge tone={outcomeTone(d.label)}>{d.label}</Badge></td>
                    <td className="td font-mono text-xs">{d.attack_probability != null ? fmtPct(d.attack_probability, 2) : '—'}</td>
                    <td className="td uppercase text-xs">{d.input_features?.proto || '—'}</td>
                    <td className="td font-mono text-xs text-slate-500">v{d.model_version}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6"><EmptyState icon={ShieldAlert} title="No predictions stored yet" /></div>
        )}
      </div>
    </div>
  );
}

