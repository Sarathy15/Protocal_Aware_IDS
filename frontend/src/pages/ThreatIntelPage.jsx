import React, { useEffect, useState } from 'react';
import { Globe, Search } from 'lucide-react';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, PageHeader, fmtDateTime } from '../components/UI';

export default function ThreatIntelPage() {
  const [mode, setMode] = useState('ip');
  const [query, setQuery] = useState('');
  const [providers, setProviders] = useState(null);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const loadMeta = async () => {
    try {
      const [p, h] = await Promise.all([api.threatProviders(), api.threatHistory(40)]);
      setProviders(p);
      setHistory(h.history || []);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadMeta();
  }, []);

  const handleLookup = async (e) => {
    e.preventDefault();
    if (!query.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = mode === 'ip' ? await api.lookupIp(query.trim()) : await api.lookupDomain(query.trim());
      setResult(res);
      await loadMeta();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence Enrichment"
        subtitle="Query configured threat intelligence providers via server-side cached APIs. Private/internal IPs are never transmitted externally."
      />

      {/* Active Provider Status Strip */}
      {providers && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {Object.entries(providers)
            .filter(([, info]) => info.configured)
            .map(([name]) => (
              <div key={name} className="card px-4 py-3.5 flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-800">{name}</span>
                <Badge tone="emerald" dot>Ready</Badge>
              </div>
            ))}
        </div>
      )}

      {/* Search Card */}
      <form onSubmit={handleLookup} className="card p-6 space-y-4">
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => { setMode('ip'); setQuery(''); }}
            className={mode === 'ip' ? 'btn-primary' : 'btn-secondary'}
          >
            IP Reputation
          </button>
          <button
            type="button"
            onClick={() => { setMode('domain'); setQuery(''); }}
            className={mode === 'domain' ? 'btn-primary' : 'btn-secondary'}
          >
            Domain / URL Lookup
          </button>
        </div>
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            className="input-dark font-mono flex-1"
            placeholder={mode === 'ip' ? 'e.g., 8.8.8.8 or 192.168.1.1 (private guard demo)' : 'e.g., example.com or https://suspicious.site/path'}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button type="submit" disabled={busy || !query.trim()} className="btn-primary">
            <Search className="h-4 w-4" />
            {busy ? 'Querying…' : 'Lookup Indicator'}
          </button>
        </div>
      </form>

      {error && <Banner tone="error" title="Lookup Failed">{error}</Banner>}

      {result && (
        <div className="card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-500">Indicator ({result.indicator_type})</p>
              <p className="text-lg font-mono font-semibold text-slate-900">{result.indicator}</p>
            </div>
            <div className="flex gap-2">
              {result.cached && <Badge tone="cyan">Cached Hit</Badge>}
              {result.is_private && <Badge tone="amber">Private IP Guard</Badge>}
            </div>
          </div>
          <Banner tone="info">{result.overall_note}</Banner>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {(result.results || [])
              .filter((item) => item.status !== 'not_configured')
              .map((item) => (
                <div key={item.provider} className="card-muted p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold uppercase text-slate-900">{item.provider}</span>
                    <Badge tone={item.status === 'ok' ? 'emerald' : 'rose'}>
                      {item.status}
                    </Badge>
                  </div>
                  {item.message && <p className="text-xs text-slate-500">{item.message}</p>}
                  {item.status === 'ok' && (
                    <pre className="text-[11px] font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded-lg p-3 overflow-x-auto max-h-44">
                      {JSON.stringify(item, null, 2)}
                    </pre>
                  )}
                </div>
              ))}
          </div>
        </div>
      )}

      {/* History */}
      <div className="card overflow-hidden">
        <div className="p-6 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">Lookup History ({history.length})</h2>
        </div>
        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50">
                  <th className="th">Timestamp</th>
                  <th className="th">Indicator</th>
                  <th className="th">Provider</th>
                  <th className="th">Status</th>
                  <th className="th">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {history.map((h) => (
                  <tr key={h.id} className="hover:bg-slate-50/80">
                    <td className="td text-xs font-mono text-slate-500">{fmtDateTime(h.looked_up_at)}</td>
                    <td className="td font-mono text-xs">{h.indicator}</td>
                    <td className="td uppercase text-xs">{h.provider}</td>
                    <td className="td"><Badge tone={h.status === 'ok' ? 'emerald' : 'slate'}>{h.status}</Badge></td>
                    <td className="td text-xs text-slate-500 max-w-md truncate">{h.reputation_summary || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6"><EmptyState icon={Globe} title="No threat intelligence lookups yet" /></div>
        )}
      </div>
    </div>
  );
}

