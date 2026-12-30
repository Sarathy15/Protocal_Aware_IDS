import React, { useEffect, useState } from 'react';
import { Database, Laptop, Play, Radio, RefreshCw, Square, Upload } from 'lucide-react';
import { api } from '../services/api';
import { Badge, Banner, EmptyState, PageHeader, fmtTime, outcomeTone } from '../components/UI';

const SAMPLE_ZEEK_INFO =
  'Paste genuine newline-delimited JSON lines from Zeek conn.log or Suricata eve.json. Raw packet payloads are stripped automatically.';

export default function LiveMonitoringPage({ liveTick }) {
  const [status, setStatus] = useState(null);
  const [events, setEvents] = useState([]);
  const [iface, setIface] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const [replaySource, setReplaySource] = useState('zeek');
  const [replayText, setReplayText] = useState('');
  const [search, setSearch] = useState('');

  const load = async () => {
    try {
      const [s, e] = await Promise.all([
        api.networkStatus(),
        api.networkEvents({ limit: 80, search }),
      ]);
      setStatus(s);
      setEvents(e.events || []);
      if (!iface && s.sensors?.zeek?.interface) setIface(s.sensors.zeek.interface);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    load();
  }, [liveTick]);

  const handleStart = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.networkStart(iface);
      setStatus(res);
      setNotice('Monitoring loop started. Live binary capture runs where installed; passive log tailing is active.');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.networkStop();
      setStatus(res);
      setNotice('Monitoring stopped cleanly.');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleReplay = async () => {
    if (!replayText.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.ingestReplay(replaySource, replayText);
      setNotice(
        `Ingested ${res.accepted} event(s) from ${res.source} (${res.duplicates_skipped} duplicates, ${res.invalid_skipped} invalid, ${res.malformed_lines} malformed lines).`
      );
      setReplayText('');
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCaptureWindows = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.captureWindowsSockets(30);
      setNotice(
        `Captured ${res.accepted} new live Windows TCP/UDP socket(s) (${res.duplicates_skipped} duplicates skipped). ${res.note}`
      );
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleIngestBenchmark = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.ingestBenchmarkBatch(10);
      setNotice(`Ingested ${res.ingested} real UNSW-NB15 held-out test records (labeled 'benchmark', NOT live traffic).`);
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const sensors = status
    ? Object.values(status.sensors || {}).filter((s) => s.running || s.available || s.log_exists)
    : [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Live Network Monitoring"
        subtitle="Control Zeek and Suricata sensors, monitor authorized interfaces, or ingest genuine JSON sensor logs."
        actions={
          <button onClick={load} className="btn-secondary">
            <RefreshCw className="h-4 w-4" />
            Refresh
          </button>
        }
      />

      {error && <Banner tone="error" title="Monitoring Error">{error}</Banner>}
      {notice && <Banner tone="success">{notice}</Banner>}

      {/* Controls Card */}
      <div className="card p-6 space-y-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="flex-1 max-w-md space-y-1.5">
            <label className="text-xs font-medium text-slate-500">Authorized Network Interface</label>
            <input
              className="input-dark font-mono"
              placeholder="e.g., eth0 or leave empty for passive log tailing"
              value={iface}
              onChange={(e) => setIface(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Badge tone={status?.monitoring_active ? 'emerald' : 'slate'} dot>
              {status?.monitoring_active ? 'Monitoring Running' : 'Stopped'}
            </Badge>
            <button onClick={handleStart} disabled={busy || status?.monitoring_active} className="btn-primary">
              <Play className="h-4 w-4" />
              Start Monitoring
            </button>
            <button onClick={handleStop} disabled={busy || !status?.monitoring_active} className="btn-danger">
              <Square className="h-4 w-4" />
              Stop
            </button>
          </div>
        </div>

        {sensors.length > 0 && (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {sensors.map((s) => (
              <div key={s.name} className="card-muted p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold uppercase tracking-wide text-slate-900">{s.name}</span>
                  <Badge tone={s.running ? 'emerald' : s.available ? 'cyan' : 'amber'} dot>
                    {s.running ? 'Capturing' : s.available ? 'Ready' : 'Log Tail Only'}
                  </Badge>
                </div>
                <p className="text-xs font-mono text-slate-500 truncate" title={s.log_path}>{s.log_path}</p>
                <div className="flex flex-wrap gap-2 text-[11px] text-slate-500">
                  <span>Mode: <strong className="text-slate-800">{s.mode}</strong></span>
                  <span>·</span>
                  <span>Log exists: <strong className="text-slate-800">{s.log_exists ? 'Yes' : 'No'}</strong></span>
                </div>
                {s.last_error && <p className="text-[11px] text-amber-800 leading-relaxed">{s.last_error}</p>}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* No-WSL Real Data Sources */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="card p-6 flex flex-col justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <Laptop className="h-4 w-4 text-sky-600" />
                Live Windows Socket Capture
              </h2>
              <Badge tone="emerald">No WSL Required</Badge>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              Snapshots this PC&apos;s real active TCP/UDP connections via <code>psutil</code>. Because OS socket tables omit packet/byte counts, XGBoost honestly marks them <code>Unsupported</code> — while remote public IPs can be checked in Threat Intelligence.
            </p>
          </div>
          <button onClick={handleCaptureWindows} disabled={busy} className="btn-primary">
            <Laptop className="h-4 w-4" />
            Capture Live Windows Connections
          </button>
        </div>

        <div className="card p-6 flex flex-col justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <Database className="h-4 w-4 text-amber-600" />
                Stream Real UNSW-NB15 Flows
              </h2>
              <Badge tone="amber">Benchmark Replay</Badge>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              Feeds 10 real held-out UNSW-NB15 test flows through exact Argus feature mapping, <code>XGBoost v2.0.0</code>, WebSocket broadcast, and database storage (strictly tagged <code>benchmark</code>).
            </p>
          </div>
          <button onClick={handleIngestBenchmark} disabled={busy} className="btn-secondary">
            <Database className="h-4 w-4 text-amber-600" />
            Ingest 10 Real Benchmark Flows
          </button>
        </div>
      </div>

      {/* JSON Log Replay / Upload */}
      <div className="card p-6 space-y-4">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Ingest Sensor JSON Logs</h2>
            <p className="text-xs text-slate-500">{SAMPLE_ZEEK_INFO}</p>
          </div>
          <select
            className="input-dark sm:w-44"
            value={replaySource}
            onChange={(e) => setReplaySource(e.target.value)}
          >
            <option value="zeek">Zeek (conn.log)</option>
            <option value="suricata">Suricata (eve.json)</option>
          </select>
        </div>
        <textarea
          rows={4}
          className="input-dark font-mono text-xs"
          placeholder='{"ts":"2026-12-29T05:00:00Z","uid":"C123","id.orig_h":"10.0.0.5","id.orig_p":52412,"id.resp_h":"93.184.216.34","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.42,"orig_bytes":612,"resp_bytes":3420,"orig_pkts":8,"resp_pkts":9,"conn_state":"SF"}'
          value={replayText}
          onChange={(e) => setReplayText(e.target.value)}
        />
        <div className="flex justify-end">
          <button onClick={handleReplay} disabled={busy || !replayText.trim()} className="btn-primary">
            <Upload className="h-4 w-4" />
            Validate, Normalize &amp; Ingest
          </button>
        </div>
      </div>

      {/* Events Table */}
      <div className="card overflow-hidden">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between p-6 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Incoming Events ({events.length})</h2>
            <p className="text-xs text-slate-500">Suricata alerts are informational security events, not definitive proof of attack.</p>
          </div>
          <div className="flex gap-2">
            <input
              className="input-dark sm:w-64"
              placeholder="Filter IP or signature…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button onClick={load} className="btn-secondary">Filter</button>
          </div>
        </div>

        {events.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50">
                  <th className="th">Time</th>
                  <th className="th">Source</th>
                  <th className="th">Source IP:Port</th>
                  <th className="th">Dest IP:Port</th>
                  <th className="th">Proto</th>
                  <th className="th">Duration</th>
                  <th className="th">Pkts (O/R)</th>
                  <th className="th">Bytes (O/R)</th>
                  <th className="th">Detection</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {events.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-50/80 transition">
                    <td className="td text-xs font-mono text-slate-500">
                      {fmtTime(ev.timestamp)}
                    </td>
                    <td className="td">
                      <Badge tone={ev.source === 'zeek' ? 'cyan' : ev.source === 'windows_socket' ? 'emerald' : 'amber'}>{ev.source}</Badge>
                    </td>
                    <td className="td font-mono text-xs">{ev.src_ip}{ev.src_port != null ? `:${ev.src_port}` : ''}</td>
                    <td className="td font-mono text-xs">{ev.dst_ip}{ev.dst_port != null ? `:${ev.dst_port}` : ''}</td>
                    <td className="td uppercase text-xs">{ev.protocol}</td>
                    <td className="td font-mono text-xs">{ev.duration != null ? `${Number(ev.duration).toFixed(3)}s` : '—'}</td>
                    <td className="td font-mono text-xs">{ev.orig_pkts ?? '—'} / {ev.resp_pkts ?? '—'}</td>
                    <td className="td font-mono text-xs">{ev.orig_bytes ?? '—'} / {ev.resp_bytes ?? '—'}</td>
                    <td className="td">
                      {ev.detection ? (
                        <Badge tone={outcomeTone(ev.detection.label)}>
                          {ev.detection.label}
                        </Badge>
                      ) : (
                        <Badge tone="slate">{ev.processing_status}</Badge>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6">
            <EmptyState
              icon={Radio}
              title="No network events recorded yet"
              description="Connect Zeek/Suricata via WSL2 or paste a genuine JSON log line above to verify ingestion end-to-end."
            />
          </div>
        )}
      </div>
    </div>
  );
}

