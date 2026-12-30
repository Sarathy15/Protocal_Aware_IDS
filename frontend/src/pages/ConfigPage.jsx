import React, { useEffect, useState } from 'react';
import { Cpu, Database, KeyRound, Radio } from 'lucide-react';
import { api } from '../services/api';
import { Badge, Banner, LoadingState, PageHeader } from '../components/UI';

export default function ConfigPage() {
  const [cfg, setCfg] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => {
    api.systemConfig().then(setCfg).catch((e) => setErr(e.message));
  }, []);

  if (err) return <Banner tone="error">{err}</Banner>;
  if (!cfg) return <LoadingState label="Loading system configuration…" />;

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Configuration"
        subtitle="Read-only operational status of sensors, ML model artifacts, database backend, and server-side threat intelligence credentials. API keys are never exposed."
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="card p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <Radio className="h-5 w-5 text-sky-600" />
            <h2 className="text-base font-semibold text-slate-900">Network Sensors</h2>
          </div>
          <div className="space-y-3 text-xs">
            <div className="card-muted p-4 flex items-center justify-between">
              <span className="font-semibold text-slate-900">Windows Live Socket Monitor (psutil)</span>
              <Badge tone="emerald" dot>Active</Badge>
            </div>
            {Object.values(cfg.sensors || {})
              .filter((s) => s.available || s.running || s.log_exists)
              .map((s) => (
                <div key={s.name} className="card-muted p-4 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold uppercase text-slate-900">{s.name}</span>
                    <Badge tone={s.available ? 'emerald' : 'cyan'}>
                      {s.available ? 'Available' : 'Log Tail Only'}
                    </Badge>
                  </div>
                  <p className="font-mono text-slate-500">{s.log_path}</p>
                </div>
              ))}
          </div>
        </div>

        <div className="card p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <Database className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold text-slate-900">Database &amp; Storage</h2>
          </div>
          <div className="card-muted p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Connection</span>
              <Badge tone={cfg.database.connected ? 'emerald' : 'rose'} dot>
                {cfg.database.connected ? 'Connected' : 'Disconnected'}
              </Badge>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Active Dialect</span>
              <span className="font-mono text-slate-900 uppercase">{cfg.database.dialect}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Feature Schema</span>
              <span className="font-mono text-sky-700">{cfg.feature_mapping_schema}</span>
            </div>
          </div>
          {cfg.database.dialect === 'sqlite' && (
            <Banner tone="info" title="PostgreSQL 17 Ready">
              Local SQLite is active out-of-the-box. To switch to PostgreSQL 17, set your real password in <code>.env</code> under <code>DATABASE_URL</code> and restart the backend.
            </Banner>
          )}
        </div>

        <div className="card p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <Cpu className="h-5 w-5 text-sky-600" />
            <h2 className="text-base font-semibold text-slate-900">XGBoost Model Artifact</h2>
          </div>
          <div className="card-muted p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Status</span>
              <Badge tone={cfg.model.loaded ? 'emerald' : 'rose'}>
                {cfg.model.loaded ? 'Loaded' : 'Missing'}
              </Badge>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Model</span>
              <span className="font-mono text-slate-900">{cfg.model.model_name} v{cfg.model.model_version}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Raw Features</span>
              <span className="font-mono text-slate-900">{cfg.model.required_features?.length || 0}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Transformed Features</span>
              <span className="font-mono text-slate-900">{cfg.model.transformed_feature_count || 0}</span>
            </div>
          </div>
        </div>

        <div className="card p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-amber-600" />
            <h2 className="text-base font-semibold text-slate-900">Threat Intelligence APIs</h2>
          </div>
          <div className="space-y-2.5">
            {Object.entries(cfg.threat_intel || {})
              .filter(([, v]) => v.configured)
              .map(([k]) => (
                <div key={k} className="card-muted px-4 py-3 flex items-center justify-between text-xs">
                  <span className="font-semibold uppercase text-slate-800">{k}</span>
                  <Badge tone="emerald" dot>Configured (server-side)</Badge>
                </div>
              ))}
          </div>
        </div>
      </div>
    </div>
  );
}

