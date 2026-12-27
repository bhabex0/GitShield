import { useState } from 'react';
import { Activity } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

const SAMPLE_EVENTS = JSON.stringify(
  [
    { event_type: 'data_download', source: 'alice', target: 'customer_export.csv' },
    { event_type: 'data_download', source: 'alice', target: 'customer_export2.csv' },
    { event_type: 'data_download', source: 'alice', target: 'customer_export3.csv' },
  ],
  null,
  2
);

export function Ueba() {
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getUebaStats().catch(() => ({})),
        api.getUebaAlerts(50).catch(() => ({ alerts: [] })),
        api.getUebaBaselines(50).catch(() => ({ baselines: [] })),
        api.getUebaAnomalies(3.0).catch(() => ({ anomalies: [] })),
      ]),
    []
  );
  const [eventsJson, setEventsJson] = useState(SAMPLE_EVENTS);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const stats = data?.[0] || {};
  const alerts: any[] = data?.[1]?.alerts || [];
  const baselines: any[] = data?.[2]?.baselines || [];
  const anomalies: any[] = data?.[3]?.anomalies || [];
  const rules: any[] = stats.rules || [];

  const ingest = async () => {
    if (!canWrite) {
      toast.error('Analyst role required to ingest UEBA events');
      return;
    }
    let parsed: any;
    try {
      parsed = JSON.parse(eventsJson || '[]');
    } catch {
      toast.error('Events must be valid JSON');
      return;
    }
    const events = Array.isArray(parsed) ? parsed : parsed.events || [];
    if (events.length === 0) {
      toast.error('Provide at least one event');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.ingestUebaEvents(events, 3.0);
      setMessage(`Ingested ${res.ingested || 0} event(s); alerts: ${(res.alerts || []).length}, anomalies: ${(res.anomalies || []).length}`);
      toast.success('UEBA events processed');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">UEBA Streaming</h1>
          <p className="page-subtitle">Synchronous stream ingestion, per-user baselines, anomaly scoring, and alert rules.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          ['Baselines', stats.baselines ?? 0],
          ['Alerts', stats.alerts ?? 0],
          ['Rules', rules.length],
          ['Anomalous users', anomalies.length],
        ].map(([label, value]) => (
          <div key={String(label)} className="card p-3">
            <p className="section-label">{String(label)}</p>
            <p className="text-lg font-semibold text-dark-text">{String(value)}</p>
          </div>
        ))}
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Activity className="w-3.5 h-3.5 text-primary-400" /> Ingest stream events</h2>
        <textarea
          className="input h-28 font-mono text-[11px]"
          value={eventsJson}
          onChange={(e) => setEventsJson(e.target.value)}
          aria-label="UEBA events JSON"
        />
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary" onClick={ingest} disabled={!canWrite || busy}>{busy ? 'Ingesting...' : 'Ingest events'}</button>
          {!canWrite && <span className="text-[10px] text-dark-muted">Analyst role required to ingest events.</span>}
          {message && <span className="text-[11px] text-dark-muted">{message}</span>}
        </div>
        <p className="text-[11px] text-dark-muted">{stats.mode || 'Events are processed synchronously through the API.'}</p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm">Detection rules</h2>
            <span className="text-[10px] text-dark-muted">{rules.length} rule(s)</span>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>ID</th><th>Name</th><th>Severity</th><th>Min occ</th><th>Enabled</th></tr></thead>
              <tbody>
                {rules.length === 0 ? (
                  <tr><td colSpan={5} className="text-center text-dark-muted py-5">No UEBA rules loaded.</td></tr>
                ) : rules.map((r) => (
                  <tr key={r.rule_id}>
                    <td className="font-mono text-[10px]">{r.rule_id}</td>
                    <td>{r.name}</td>
                    <td><span className="badge badge-info">{r.severity}</span></td>
                    <td>{r.min_occurrences}</td>
                    <td>{r.enabled ? 'yes' : 'no'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm">Recent alerts</h2>
            <span className="text-[10px] text-dark-muted">{alerts.length} alert(s)</span>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Rule</th><th>User</th><th>Severity</th><th>Message</th></tr></thead>
              <tbody>
                {alerts.length === 0 ? (
                  <tr><td colSpan={4} className="text-center text-dark-muted py-5">No alerts yet. Ingest events above to trigger rules.</td></tr>
                ) : alerts.map((a, i) => (
                  <tr key={`${a.rule_id || 'alert'}-${i}`}>
                    <td className="font-mono text-[10px]">{a.rule_id || a.rule_name || '-'}</td>
                    <td>{a.user_id || a.source || '-'}</td>
                    <td><span className="badge badge-high">{a.severity || 'unknown'}</span></td>
                    <td className="text-dark-muted text-[11px]">{String(a.message || JSON.stringify(a)).slice(0, 100)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm">User baselines</h2>
          <span className="text-[10px] text-dark-muted">{baselines.length} baseline(s)</span>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>User</th><th>Anomaly score</th><th>Details</th></tr></thead>
            <tbody>
              {baselines.length === 0 ? (
                <tr><td colSpan={3} className="text-center text-dark-muted py-5">No baselines yet.</td></tr>
              ) : baselines.map((b) => (
                <tr key={b.user_id}>
                  <td>{b.user_id}</td>
                  <td>{Number(b.anomaly_score || 0).toFixed(2)}</td>
                  <td className="text-dark-muted text-[11px]">{JSON.stringify(b.details || {}).slice(0, 100)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Ueba;
