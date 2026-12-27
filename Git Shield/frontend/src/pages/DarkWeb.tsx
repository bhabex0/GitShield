import { useState } from 'react';
import { Globe2 } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function DarkWeb() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, loading, reload } = useApiData(
    () => Promise.all([api.getDarkWebAlerts().catch(() => ({ items: [], total: 0 }))]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [sourceType, setSourceType] = useState('csv');
  const [content, setContent] = useState('indicator,type,severity,source\nexample.com,domain,high,internal-feed');
  const [out, setOut] = useState<any>(null);
  const alerts = data?.[0] || {};
  const items: any[] = alerts.items || [];

  const correlate = async (alertId?: number) => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try {
      const r = await api.correlateDarkWeb(alertId);
      setOut(r);
      toast.success('Dark web correlation completed');
      reload();
    } catch (e: any) { toast.error(e?.message || 'Correlation failed'); }
    finally { setBusy(false); }
  };

  const importIndicators = async () => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try {
      const r = await api.importDarkWebIndicators({ source_type: sourceType, content });
      setOut(r);
      toast.success('Indicators imported');
      reload();
    } catch (e: any) { toast.error(e?.message || 'Import failed'); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><Globe2 className="w-5 h-5 text-primary-400" /> Dark Web Correlation</h1>
          <p className="page-subtitle">Approved threat-intel provider matches correlated with monitored findings and users. {alerts.total ?? items.length} alert(s).</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="card p-4 space-y-2">
        <div className="flex flex-wrap gap-2 items-center">
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => correlate()}>Correlate all alerts</button>
          {out && <span className="text-[10px] text-dark-muted">Last result: {JSON.stringify(out).slice(0, 220)}</span>}
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>ID</th><th>Indicator</th><th>Type</th><th>Severity</th><th>Source</th><th>First seen</th><th>Actions</th></tr></thead>
            <tbody>
              {loading && items.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-dark-muted py-4">Loading...</td></tr>
              ) : items.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-dark-muted py-4">No dark web alerts recorded yet.</td></tr>
              ) : items.map((a: any, i: number) => (
                <tr key={a.id || a.alert_id || i}>
                  <td className="font-mono text-[10px]">{a.id || a.alert_id || i}</td>
                  <td>{a.indicator || a.matched_value || a.title || '-'}</td>
                  <td>{a.indicator_type || a.type || '-'}</td>
                  <td><span className={`badge badge-${String(a.severity || 'medium').toLowerCase()}`}>{a.severity || '-'}</span></td>
                  <td className="text-[11px] text-dark-muted">{a.source || a.provider || '-'}</td>
                  <td className="text-[11px] text-dark-muted">{formatDate(a.first_seen_at || a.created_at || a.detected_at)}</td>
                  <td><button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => correlate(Number(a.id || a.alert_id))}>Correlate</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">Import Indicators</h2>
        <p className="text-[11px] text-dark-muted">Import approved indicators from CSV, MISP JSON, or STIX content. Requires analyst role.</p>
        <div className="flex gap-2 items-end flex-wrap">
          <div><label className="form-label" htmlFor="lbl-source-type">Source type</label><select className="input" value={sourceType} onChange={(e) => setSourceType(e.target.value)} id="lbl-source-type"><option>csv</option><option>misp</option><option>stix</option></select></div>
        </div>
        <textarea className="input font-mono text-[10px]" rows={5} value={content} onChange={(e) => setContent(e.target.value)} aria-label="Dark web indicator content" />
        <button className="btn-primary" disabled={!canAnalyst || busy} onClick={importIndicators}>Import indicators</button>
      </div>
    </div>
  );
}

export default DarkWeb;
