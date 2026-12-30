import React, { useEffect, useState } from 'react';
import { Brain, Play } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, PageHeader, fmtNum, fmtPct } from '../components/UI';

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

export default function ExplainableAIPage() {
  const [globalShap, setGlobalShap] = useState(null);
  const [samples, setSamples] = useState([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [localRes, setLocalRes] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.globalShap(50).then(setGlobalShap).catch((e) => setError(e.message));
    api.benchmarkSamples(24).then((r) => setSamples(r.samples || [])).catch(() => {});
  }, []);

  const runComparison = async () => {
    const rec = samples[selectedIdx]?.features;
    if (!rec) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.explainCompare(rec, 12, 400);
      setLocalRes(res);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Explainable AI (SHAP & LIME)"
        subtitle="Inspect global feature importance via SHAP TreeExplainer and compare local SHAP log-odds attributions against LIME probability surrogates."
      />

      {error && <Banner tone="error" title="Explainability Error">{error}</Banner>}

      {/* Global SHAP */}
      <div className="card p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Global SHAP Feature Importance</h2>
            <p className="text-xs text-slate-500">
              Mean |SHAP| aggregated to base flow features across {globalShap?.sample_count ?? '—'} held-out evaluation records
            </p>
          </div>
          <Badge tone="cyan">TreeExplainer</Badge>
        </div>
        {globalShap?.features?.length > 0 ? (
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={globalShap.features} layout="vertical" margin={{ top: 4, right: 20, left: 20, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                <XAxis type="number" stroke="#475569" fontSize={12} fontWeight={600} />
                <YAxis type="category" dataKey="feature" stroke="#0f172a" fontSize={12} fontWeight={700} width={76} />
                <Tooltip {...TOOLTIP_STYLE} />
                <Bar dataKey="mean_abs_shap" fill="#0284c7" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <EmptyState icon={Brain} title="Loading global SHAP summary…" />
        )}
      </div>

      {/* Record Selector */}
      <div className="card p-6 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div className="flex-1 max-w-xl space-y-1.5">
          <label className="text-xs font-medium text-slate-500">Select Held-Out Evaluation Record</label>
          <select
            className="input-dark font-mono text-xs"
            value={selectedIdx}
            onChange={(e) => setSelectedIdx(Number(e.target.value))}
          >
            {samples.map((s, idx) => (
              <option key={idx} value={idx}>
                #{idx + 1} · {s.attack_cat} (True: {s.true_label === 1 ? 'Attack' : 'Normal'}) · proto={s.features.proto} · sbytes={s.features.sbytes} · dur={Number(s.features.dur).toFixed(3)}s
              </option>
            ))}
          </select>
        </div>
        <button onClick={runComparison} disabled={busy || !samples.length} className="btn-primary">
          <Play className="h-4 w-4" />
          {busy ? 'Computing SHAP + LIME…' : 'Explain & Compare'}
        </button>
      </div>

      {localRes && (
        <>
          {/* Agreement KPIs */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">Predicted Class</p>
              <p className="text-xl font-semibold text-slate-900 mt-1">{localRes.shap.label}</p>
              <p className="text-xs text-slate-500 mt-0.5">P(Attack) = {fmtPct(localRes.shap.attack_probability, 2)}</p>
            </div>
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">Spearman Rank ρ</p>
              <p className="text-xl font-mono font-semibold text-sky-700 mt-1">
                {fmtNum(localRes.comparison.spearman_rank_correlation, 3)}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">SHAP vs LIME magnitudes</p>
            </div>
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">Top-K Overlap</p>
              <p className="text-xl font-mono font-semibold text-emerald-700 mt-1">
                {fmtPct(localRes.comparison.top_k_overlap, 1)}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">Top {localRes.comparison.top_k} shared features</p>
            </div>
            <div className="card p-5">
              <p className="text-xs text-slate-500 uppercase">LIME Local R²</p>
              <p className="text-xl font-mono font-semibold text-slate-900 mt-1">
                {fmtNum(localRes.lime.local_r2_score, 3)}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">Surrogate fidelity</p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Local SHAP */}
            <div className="card p-6 space-y-4">
              <div>
                <h3 className="text-base font-semibold text-slate-900">Local SHAP Contributions</h3>
                <p className="text-xs text-slate-500">
                  Base margin: <span className="font-mono">{fmtNum(localRes.shap.base_value, 3)}</span> → Final: <span className="font-mono">{fmtNum(localRes.shap.predicted_margin, 3)}</span>
                </p>
              </div>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={localRes.shap.contributions} layout="vertical" margin={{ left: 16, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                    <XAxis type="number" stroke="#475569" fontSize={11} fontWeight={600} />
                    <YAxis type="category" dataKey="feature" stroke="#0f172a" fontSize={12} fontWeight={700} width={72} />
                    <Tooltip {...TOOLTIP_STYLE} />
                    <ReferenceLine x={0} stroke="#94a3b8" />
                    <Bar dataKey="shap_value" radius={[0, 4, 4, 0]}>
                      {localRes.shap.contributions.map((entry) => (
                        <Cell key={entry.feature} fill={entry.shap_value >= 0 ? '#e11d48' : '#059669'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Local LIME */}
            <div className="card p-6 space-y-4">
              <div>
                <h3 className="text-base font-semibold text-slate-900">Local LIME Contributions</h3>
                <p className="text-xs text-slate-500">
                  Surrogate probability intercept: <span className="font-mono">{fmtNum(localRes.lime.intercept, 3)}</span>
                </p>
              </div>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={localRes.lime.contributions} layout="vertical" margin={{ left: 16, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                    <XAxis type="number" stroke="#475569" fontSize={11} fontWeight={600} />
                    <YAxis type="category" dataKey="feature" stroke="#0f172a" fontSize={12} fontWeight={700} width={72} />
                    <Tooltip {...TOOLTIP_STYLE} />
                    <ReferenceLine x={0} stroke="#94a3b8" />
                    <Bar dataKey="lime_weight" radius={[0, 4, 4, 0]}>
                      {localRes.lime.contributions.map((entry) => (
                        <Cell key={entry.feature} fill={entry.lime_weight >= 0 ? '#e11d48' : '#059669'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Comparison Table */}
          <div className="card overflow-hidden">
            <div className="p-6 border-b border-slate-200">
              <h3 className="text-base font-semibold text-slate-900">Feature Attribution Comparison</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50">
                    <th className="th">Feature</th>
                    <th className="th">SHAP Value</th>
                    <th className="th">LIME Weight</th>
                    <th className="th">Directional Sign</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {localRes.comparison.feature_comparison.map((row) => (
                    <tr key={row.feature} className="hover:bg-slate-50/80">
                      <td className="td font-mono text-xs text-sky-800">{row.feature}</td>
                      <td className="td font-mono text-xs">{fmtNum(row.shap_value, 4)}</td>
                      <td className="td font-mono text-xs">{fmtNum(row.lime_weight, 4)}</td>
                      <td className="td">
                        <Badge tone={row.sign_match === true ? 'emerald' : row.sign_match === false ? 'rose' : 'slate'}>
                          {row.sign_match === true ? 'Aligned' : row.sign_match === false ? 'Divergent' : 'Zero'}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* Comprehensive Theory & Methodology Report Section */}
      <div className="card p-6 lg:p-8 space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
          <div>
            <h2 className="text-xl font-extrabold tracking-tight text-slate-950">
              Explainable AI — Theory, Equations &amp; Working Report
            </h2>
            <p className="text-sm font-medium text-slate-600 mt-1">
              Academic overview of how SHAP, LIME, and agreement verification operate inside SentinelXAI on the XGBoost v2.0.0 flow model.
            </p>
          </div>
          <Badge tone="cyan">Technical Reference</Badge>
        </div>

        {/* 1. Why XAI Matters */}
        <div className="space-y-2">
          <h3 className="text-base font-bold text-slate-900">1. Why Explainable AI (XAI) Is Required in Intrusion Detection</h3>
          <ul className="list-disc list-inside space-y-1.5 text-sm text-slate-700 leading-relaxed">
            <li><strong>Black-box risk:</strong> Gradient-boosted ensembles like XGBoost achieve high accuracy (88.15%, ROC-AUC 0.9801) by combining hundreds of interacting decision trees, making raw outputs opaque to SOC analysts.</li>
            <li><strong>Operational trust &amp; triage:</strong> Analysts must know <em>which flow attributes</em> (e.g., byte volume, packet rate, protocol, service) triggered an alert before blocking traffic or escalating an incident.</li>
            <li><strong>Shortcut &amp; bias auditing:</strong> Local and global explanations expose dataset artifacts (such as Zeek payload-byte vs. Argus wire-byte shifts or repeated short UDP/DNS flows) instead of blindly trusting high accuracy.</li>
            <li><strong>Dual-explainer strategy:</strong> Relying on a single explainer risks method-specific blind spots. SentinelXAI pairs exact tree-based <strong>SHAP</strong> attributions with model-agnostic <strong>LIME</strong> surrogates and verifies both experimentally.</li>
          </ul>
        </div>

        {/* 2. SHAP & LIME Side-by-Side */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="card-muted p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-slate-900">2. SHAP (SHapley Additive exPlanations)</h3>
              <Badge tone="cyan">Exact · TreeExplainer</Badge>
            </div>
            <p className="text-sm text-slate-700 leading-relaxed">
              Derived from <strong>cooperative game theory</strong>, SHAP treats each network feature as a player contributing to the model&apos;s prediction relative to the baseline expected value.
            </p>
            <div className="rounded-xl border border-slate-200 bg-white px-4 py-3 font-mono text-xs font-semibold text-sky-800 overflow-x-auto">
              f(x) = φ₀ + Σ φᵢ   where φ₀ = E[f(X)] (base log-odds margin)
            </div>
            <ul className="list-disc list-inside space-y-1.5 text-xs text-slate-700 leading-relaxed">
              <li><strong>TreeExplainer:</strong> Exploits XGBoost&apos;s tree structure to compute exact Shapley values in polynomial time without noisy approximation.</li>
              <li><strong>Output space:</strong> Explains XGBoost&apos;s raw <strong>log-odds margin</strong> (positive φᵢ pushes toward Attack, negative φᵢ pushes toward Normal).</li>
              <li><strong>Additivity verified:</strong> Reconstructing <code>φ₀ + Σ φᵢ</code> matches XGBoost&apos;s margin within <code>1.43 × 10⁻⁶</code> max error across 50 tested records.</li>
              <li><strong>One-hot aggregation:</strong> Encoded categorical indicators (<code>proto_*</code>, <code>service_*</code>, <code>state_*</code>) are summed back to their 13 human-readable parent flow features.</li>
              <li><strong>Global vs. local:</strong> Global importance averages <code>|φᵢ|</code> across held-out flows; local waterfall charts explain one specific connection.</li>
            </ul>
          </div>

          <div className="card-muted p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-slate-900">3. LIME (Local Interpretable Model-Agnostic)</h3>
              <Badge tone="emerald">Surrogate · Tabular</Badge>
            </div>
            <p className="text-sm text-slate-700 leading-relaxed">
              LIME approximates XGBoost locally around a single flow <em>x</em> by generating perturbed neighbor samples and fitting a sparse, weighted linear regression model.
            </p>
            <div className="rounded-xl border border-slate-200 bg-white px-4 py-3 font-mono text-xs font-semibold text-emerald-800 overflow-x-auto">
              ξ(x) = argmin [ L(f, g, πₓ) + Ω(g) ]   (local fidelity + simplicity)
            </div>
            <ul className="list-disc list-inside space-y-1.5 text-xs text-slate-700 leading-relaxed">
              <li><strong>Background distribution:</strong> Uses the saved training-set matrix (<code>background_sample.npy</code>, 400 scaled rows) so perturbations match realistic feature scales.</li>
              <li><strong>Output space:</strong> Fits the linear surrogate directly in <strong>predicted probability space</strong> <code>P(Attack | x)</code>, weighted by exponential kernel proximity <code>πₓ</code>.</li>
              <li><strong>Local R² score:</strong> Measures how faithfully the simple linear model reproduces XGBoost in the neighborhood of <em>x</em> (higher R² = better local fit).</li>
              <li><strong>Deterministic seeding:</strong> Uses a fixed random seed (<code>42</code>) so explanations are reproducible across repeated audits.</li>
              <li><strong>Safety verified:</strong> Zero base-feature substring collisions detected during rule-to-feature mapping across all 13 features.</li>
            </ul>
          </div>
        </div>

        {/* 3. SHAP vs LIME Comparison Table */}
        <div className="space-y-3">
          <h3 className="text-base font-bold text-slate-900">4. SHAP vs. LIME — Technical Comparison</h3>
          <div className="overflow-x-auto rounded-xl border border-slate-200">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50">
                  <th className="th">Property</th>
                  <th className="th">SHAP (TreeExplainer)</th>
                  <th className="th">LIME (LimeTabularExplainer)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                <tr><td className="td font-bold text-slate-900">Foundation</td><td className="td">Cooperative game theory (Shapley axioms)</td><td className="td">Local sparse linear surrogate model</td></tr>
                <tr><td className="td font-bold text-slate-900">Model Coupling</td><td className="td">Tree-specific (exact on XGBoost)</td><td className="td">Model-agnostic (queries <code>predict_proba</code>)</td></tr>
                <tr><td className="td font-bold text-slate-900">Output Scale</td><td className="td font-mono">Log-odds margin</td><td className="td font-mono">Probability [0, 1]</td></tr>
                <tr><td className="td font-bold text-slate-900">Global Explanations</td><td className="td">Yes (mean |SHAP| over dataset)</td><td className="td">No (strictly local per record)</td></tr>
                <tr><td className="td font-bold text-slate-900">Additivity Guarantee</td><td className="td">Yes (exact, error ≤ 1.43×10⁻⁶)</td><td className="td">Approximate (measured via local R²)</td></tr>
                <tr><td className="td font-bold text-slate-900">Avg. Runtime (v2.0.0)</td><td className="td font-mono">~16 ms (with inference)</td><td className="td font-mono">~80 ms (400 perturbations)</td></tr>
              </tbody>
            </table>
          </div>
        </div>

        {/* 4. Agreement Metrics & Step-by-Step Pipeline */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="card-muted p-5 space-y-2.5">
            <h3 className="text-base font-bold text-slate-900">5. How Agreement Is Quantified</h3>
            <p className="text-xs text-slate-600">
              Because SHAP uses log-odds and LIME uses probabilities, their raw numbers are <strong>never compared directly</strong>. Instead we evaluate scale-invariant metrics:
            </p>
            <ul className="list-disc list-inside space-y-1.5 text-xs text-slate-700 leading-relaxed">
              <li><strong>Spearman Rank Correlation (ρ):</strong> Measures monotonic agreement between <code>|SHAP|</code> and <code>|LIME|</code> feature importance rankings (−1 to +1).</li>
              <li><strong>Top-K Feature Overlap:</strong> Fraction of the top 5 most influential features shared by both SHAP and LIME (measured avg. <strong>41.7%</strong> across 12 diverse flows).</li>
              <li><strong>Directional Sign Agreement:</strong> Checks whether both explainers agree on whether a feature pushes risk <em>up</em> (Attack) or <em>down</em> (Normal).</li>
            </ul>
          </div>

          <div className="card-muted p-5 space-y-2.5">
            <h3 className="text-base font-bold text-slate-900">6. Pipeline Execution &amp; Key Limitations</h3>
            <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-700 leading-relaxed">
              <li>Validate all 13 flow features and transform via the saved training <code>ColumnTransformer</code>.</li>
              <li>Generate XGBoost prediction and raw attack probability (<code>thr = 0.54</code>).</li>
              <li>Run <code>TreeExplainer</code> (SHAP) and <code>LimeTabularExplainer</code> (LIME) in parallel semantic space.</li>
              <li>Pass top-ranked features to the <strong>Protocol-Aware Constraint Engine</strong> &amp; <strong>Attribution Verification</strong> page to test whether controlled, valid changes actually shift XGBoost&apos;s output.</li>
            </ol>
            <p className="text-[11px] font-medium text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
              <strong>Important Limitation:</strong> High attribution magnitude does <em>not</em> prove causality or guarantee that changing one feature independently is protocol-valid — always interpret XAI alongside <strong>Protocol Validation</strong> and <strong>Attribution Verification</strong>.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

