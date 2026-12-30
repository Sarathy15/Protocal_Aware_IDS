import React from 'react';
import { AlertCircle, CheckCircle2, Info, Loader2 } from 'lucide-react';

export const LIGHT_TOOLTIP_STYLE = {
  contentStyle: {
    backgroundColor: '#ffffff',
    borderColor: '#e2e8f0',
    borderRadius: '12px',
    fontSize: '12px',
    color: '#0f172a',
    boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.12)',
  },
  labelStyle: { color: '#0f172a', fontWeight: 600, marginBottom: '2px' },
  itemStyle: { color: '#334155' },
};

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div className="space-y-1.5">
        <h1 className="text-3xl font-extrabold tracking-tight text-slate-950">{title}</h1>
        {subtitle && <p className="text-sm font-medium text-slate-600 max-w-3xl leading-relaxed">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
  );
}

export function StatCard({ label, value, hint, icon: Icon, tone = 'cyan' }) {
  const toneMap = {
    cyan: 'text-sky-700 bg-sky-50 border-sky-200',
    emerald: 'text-emerald-700 bg-emerald-50 border-emerald-200',
    rose: 'text-rose-700 bg-rose-50 border-rose-200',
    amber: 'text-amber-700 bg-amber-50 border-amber-200',
    slate: 'text-slate-700 bg-slate-100 border-slate-200',
  };
  return (
    <div className="card p-5 transition hover:border-sky-300 hover:shadow-[0_12px_28px_-12px_rgba(2,132,199,0.20)]">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 space-y-1.5">
          <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">{label}</p>
          <p className="text-3xl font-extrabold tracking-tight text-slate-950 font-mono truncate">{value}</p>
          {hint && <p className="text-xs font-medium text-slate-500 truncate">{hint}</p>}
        </div>
        {Icon && (
          <div className={`shrink-0 rounded-xl border p-2.5 ${toneMap[tone] || toneMap.cyan}`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  );
}

export function Badge({ children, tone = 'slate', dot = false }) {
  const tones = {
    cyan: 'bg-sky-50 text-sky-700 border-sky-200',
    emerald: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    amber: 'bg-amber-50 text-amber-800 border-amber-200',
    rose: 'bg-rose-50 text-rose-700 border-rose-200',
    slate: 'bg-slate-100 text-slate-700 border-slate-200',
  };
  const dots = {
    cyan: 'bg-sky-500',
    emerald: 'bg-emerald-500',
    amber: 'bg-amber-500',
    rose: 'bg-rose-500',
    slate: 'bg-slate-400',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap ${tones[tone] || tones.slate}`}>
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${dots[tone] || dots.slate}`} />}
      {children}
    </span>
  );
}

export function Banner({ tone = 'info', title, children }) {
  const styles = {
    info: { wrap: 'border-sky-200 bg-sky-50/90 text-sky-900', icon: 'text-sky-600', Icon: Info },
    error: { wrap: 'border-rose-200 bg-rose-50/90 text-rose-900', icon: 'text-rose-600', Icon: AlertCircle },
    success: { wrap: 'border-emerald-200 bg-emerald-50/90 text-emerald-900', icon: 'text-emerald-600', Icon: CheckCircle2 },
    warn: { wrap: 'border-amber-200 bg-amber-50/90 text-amber-900', icon: 'text-amber-600', Icon: AlertCircle },
  };
  const { wrap, icon, Icon } = styles[tone] || styles.info;
  return (
    <div className={`flex items-start gap-3 rounded-xl border px-4 py-3 text-sm ${wrap}`}>
      <Icon className={`h-4 w-4 shrink-0 mt-0.5 ${icon}`} />
      <div className="space-y-0.5 min-w-0">
        {title && <p className="font-semibold">{title}</p>}
        <div className="text-xs/relaxed opacity-90">{children}</div>
      </div>
    </div>
  );
}

export function LoadingState({ label = 'Loading data…' }) {
  return (
    <div className="card flex items-center justify-center gap-3 p-12 text-slate-600">
      <Loader2 className="h-5 w-5 animate-spin text-sky-600" />
      <span className="text-sm font-medium">{label}</span>
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 px-6 py-12 text-center">
      {Icon && (
        <div className="mb-3 rounded-2xl border border-slate-200 bg-white p-3 text-slate-500 shadow-sm">
          <Icon className="h-6 w-6" />
        </div>
      )}
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      {description && <p className="mt-1 max-w-md text-xs text-slate-500 leading-relaxed">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function fmtPct(v, digits = 1) {
  if (v == null || Number.isNaN(Number(v))) return '—';
  return `${(Number(v) * 100).toFixed(digits)}%`;
}

export function fmtNum(v, digits = 4) {
  if (v == null || Number.isNaN(Number(v))) return '—';
  return Number(v).toFixed(digits);
}

export function fmtDateTime(ts) {
  if (!ts) return '—';
  const normalized = typeof ts === 'string' && !/Z|[+-]\d{2}:\d{2}$/.test(ts) ? `${ts}Z` : ts;
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
}

export function fmtTime(ts) {
  if (!ts) return '—';
  const normalized = typeof ts === 'string' && !/Z|[+-]\d{2}:\d{2}$/.test(ts) ? `${ts}Z` : ts;
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString();
}

export function outcomeTone(outcome) {
  if (outcome === 'VERIFIED' || outcome === 'ACCEPTED' || outcome === 'HIGH' || outcome === 'Normal') return 'emerald';
  if (outcome === 'PARTIALLY VERIFIED' || outcome === 'MODERATE' || outcome === 'Unsupported') return 'amber';
  if (outcome === 'UNVERIFIED' || outcome === 'REJECTED' || outcome === 'LOW' || outcome === 'LIMITED' || outcome === 'Attack') return 'rose';
  return 'slate';
}
