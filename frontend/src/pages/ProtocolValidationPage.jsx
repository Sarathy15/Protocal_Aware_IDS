import React, { useEffect, useState } from 'react';
import { CheckCircle2, Scale } from 'lucide-react';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, PageHeader, outcomeTone } from '../components/UI';

const SAMPLE_INVALID = {
  dur: 0.5,
  proto: 'udp',
  state: 'INT',
  spkts: 0,
  dpkts: 2,
  sbytes: 512,
  dbytes: 100,
  rate: 999.0,
  smean: 80000,
  swin: 8192,
};

export default function ProtocolValidationPage() {
  const [rules, setRules] = useState(null);
  const [recordJson, setRecordJson] = useState(JSON.stringify(SAMPLE_INVALID, null, 2));
  const [validation, setValidation] = useState(null);
  const [experiments, setExperiments] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.constraintRules().then(setRules).catch((e) => setError(e.message));
    api.experiments().then((r) => setExperiments(r.experiments || [])).catch(() => {});
  }, []);

  const handleValidate = async () => {
    setError(null);
    try {
      const parsed = JSON.parse(recordJson);
      const res = await api.validateRecord(parsed, true);
      setValidation(res);
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Protocol-Aware Constraint Validation"
        subtitle="Validate candidate flow records against mathematical, protocol-semantic, and derived-feature dependency constraints."
      />

      {error && <Banner tone="error">{error}</Banner>}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">Interactive Record Validator</h2>
            <Badge tone="amber">Flow-Level Scope</Badge>
          </div>
          <textarea
            rows={11}
            className="input-dark font-mono text-xs"
            value={recordJson}
            onChange={(e) => setRecordJson(e.target.value)}
          />
          <button onClick={handleValidate} className="btn-primary w-full">
            <CheckCircle2 className="h-4 w-4" />
            Validate Against Protocol Rules
          </button>
        </div>

        <div className="card p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-900">Validation Outcome</h2>
          {validation ? (
            <div className="space-y-4">
              <div className="card-muted p-4 flex items-center justify-between">
                <div>
                  <p className="text-xs text-slate-500">Protocol: <span className="uppercase text-slate-800 font-mono">{validation.protocol}</span></p>
                  <p className="text-sm text-slate-700 mt-0.5">{validation.checked_rules_count} rules evaluated</p>
                </div>
                <Badge tone={outcomeTone(validation.status)} dot>{validation.status}</Badge>
              </div>
              {validation.violations.length > 0 ? (
                <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                  {validation.violations.map((v, i) => (
                    <div key={i} className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-rose-800">{v.rule_id} · {v.feature}</span>
                        <Badge tone="rose">{v.category}</Badge>
                      </div>
                      <p className="text-rose-900">{v.message}</p>
                      <p className="text-rose-700/80 font-mono">Expected: {v.expected} | Actual: {String(v.actual)}</p>
                    </div>
                  ))}
                </div>
              ) : (
                <Banner tone="success" title="All flow-level constraints satisfied">
                  {validation.scope_note}
                </Banner>
              )}
            </div>
          ) : (
            <EmptyState
              icon={Scale}
              title="Ready to validate"
              description="Test a record (the default example intentionally violates UDP, packet-size, zero-packet, and rate rules)."
            />
          )}
        </div>
      </div>

      {/* Rule Repository */}
      {rules && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="card p-6 space-y-3">
            <h3 className="text-base font-semibold text-slate-900">Protocol-Semantic Rules</h3>
            <div className="space-y-2.5">
              {rules.protocol_rules.map((r) => (
                <div key={r.id} className="card-muted p-3.5 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-sky-700">{r.id}</span>
                    <Badge tone="cyan">{r.protocols.join(', ').toUpperCase()}</Badge>
                  </div>
                  <p className="text-slate-700">{r.description}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="card p-6 space-y-3">
            <h3 className="text-base font-semibold text-slate-900">Feature Dependency Rules</h3>
            <div className="space-y-2.5">
              {rules.dependency_rules.map((r) => (
                <div key={r.id} className="card-muted p-3.5 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-emerald-700">{r.id} · {r.target}</span>
                    <Badge tone="slate">← {r.depends_on.join(', ')}</Badge>
                  </div>
                  <p className="text-slate-700">{r.description}</p>
                  {r.formula && <p className="font-mono text-[11px] text-slate-500">{r.formula}</p>}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Modification Log */}
      <div className="card overflow-hidden">
        <div className="p-6 border-b border-slate-200">
          <h3 className="text-base font-semibold text-slate-900">Recent Modification Validation Log ({experiments.length})</h3>
          <p className="text-xs text-slate-500">Experimental records strictly isolated from captured traffic.</p>
        </div>
        {experiments.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50">
                  <th className="th">Feature</th>
                  <th className="th">Direction</th>
                  <th className="th">Original → Modified</th>
                  <th className="th">Status</th>
                  <th className="th">Δ Prob</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {experiments.slice(0, 20).map((e) => (
                  <tr key={e.id} className="hover:bg-slate-50/80">
                    <td className="td font-mono text-xs text-sky-800">{e.target_feature}</td>
                    <td className="td text-xs capitalize">{e.direction}</td>
                    <td className="td font-mono text-xs">{Number(e.original_value).toFixed(2)} → {Number(e.modified_value).toFixed(2)}</td>
                    <td className="td"><Badge tone={outcomeTone(e.constraint_status)}>{e.constraint_status}</Badge></td>
                    <td className="td font-mono text-xs">{e.probability_difference != null ? Number(e.probability_difference).toFixed(4) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6"><EmptyState icon={Scale} title="No modification experiments logged yet" description="Run Attribution Verification to generate protocol-checked experiments." /></div>
        )}
      </div>
    </div>
  );
}

