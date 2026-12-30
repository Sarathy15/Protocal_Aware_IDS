import React from 'react';
import { FileDown, FileSpreadsheet, FileText } from 'lucide-react';
import { api } from '../services/api';
import { PageHeader } from '../components/UI';

const REPORTS = [
  {
    kind: 'detection',
    title: 'Detection & Classification Report',
    description: 'Export recent XGBoost Normal/Attack/Unsupported predictions, raw probabilities, and model versions.',
  },
  {
    kind: 'verification',
    title: 'Attribution Verification Report',
    description: 'Export experimental feature attribution verification outcomes, valid ratios, directional consistency, and SHAP–LIME overlap.',
  },
  {
    kind: 'reliability',
    title: 'Prediction & Explanation Reliability Report',
    description: 'Export held-out UNSW-NB15 evaluation metrics, Brier Score, Expected Calibration Error (ECE), and explanation stability summaries.',
  },
];

export default function ReportsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Exportable Reports"
        subtitle="Generate downloadable CSV and PDF reports sourced directly from stored database records and model evaluation artifacts."
      />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {REPORTS.map((r) => (
          <div key={r.kind} className="card p-6 flex flex-col justify-between gap-6">
            <div className="space-y-3">
              <div className="inline-flex rounded-xl border border-sky-200 bg-sky-50 p-2.5 text-sky-700">
                <FileDown className="h-5 w-5" />
              </div>
              <h2 className="text-base font-semibold text-slate-900">{r.title}</h2>
              <p className="text-xs text-slate-500 leading-relaxed">{r.description}</p>
            </div>
            <div className="flex gap-2.5">
              <a href={api.reportUrl(r.kind, 'csv')} className="btn-secondary flex-1" download>
                <FileSpreadsheet className="h-4 w-4 text-emerald-600" />
                CSV
              </a>
              <a href={api.reportUrl(r.kind, 'pdf')} className="btn-primary flex-1" download>
                <FileText className="h-4 w-4" />
                PDF
              </a>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

