import { useState } from 'react';
import { Activity as ActivityIcon } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Activity() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, loading, reload } = useApiData(
    () =>
      Promise.all([
        api.getActivityAnalytics(30).catch(() => ({})),
        api.getActivity({ limit: 100 }).catch(() => ({ items: [] })),
        api.getActivityAlerts().catch(() => ({ items: [] })),
        api.getOsintLeads().catch(() => ({ items: [] })),
      ]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [username, setUsername] = useState('');
  const [historyRepo, setHistoryRepo] = useState('');
  const [profile, setProfile] = useState<any>(null);
  const [historyOut, setHistoryOut] = useState<any>(null);
  const [leadForm, setLeadForm] = useState({ username: '', risk_level: 'medium', notes: '' });
  const analytics = data?.[0] || {};
  const activityItems: any[] = data?.[1]?.items || [];
  const alerts: any[] = data?.[2]?.items || [];
  const leads: any[] = data?.[3]?.items || [];

  const action = async (fn: () => Promise<any>, ok: string, setter: (v: any) => void) => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try { const r = await fn(); setter(r); toast.success(ok); reload(); }
    catch (e: any) { toast.error(e?.message || 'Request failed'); }
    finally { setBusy(false); }
  };

  const lookupProfile = async () => {
    if (!username) { toast.error('Enter a GitHub username'); return; }
    try { setProfile(await api.getOsintProfile(username)); }
    catch (e: any) { toast.error(e?.message || 'OSINT lookup failed'); }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><ActivityIcon className="w-5 h-5 text-primary-400" /> User Activity, OSINT &amp; Git History</h1>
          <p className="page-subtitle">Monitor approved users&apos; public GitHub activity, OSINT pivots, activity alerts, git-history scans and leads. Viewer-readable; mutations require analyst.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
        {[
          ['Analytics window (days)', analytics.days ?? 30],
          ['Activity events', analytics.total_events ?? analysisCount(analytics, activityItems.length)],
          ['Activity alerts', alerts.length],
          ['OSINT leads', leads.length],
        ].map(([label, value]) => (
          <div key={String(label)} className="track-card flex-col items-start gap-0.5">
            <span className="section-label">{label}</span><span className="text-dark-text text-sm">{String(value)}</span>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Collect GitHub Activity</h2>
          <div className="flex gap-2 flex-wrap">
            <input className="input flex-1 min-w-[180px]" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="github username" aria-label="GitHub username" />
            <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.collectActivity(username), 'Activity collected', setProfile)}>Collect activity</button>
            <button className="btn-secondary" onClick={lookupProfile}>OSINT profile</button>
          </div>
          {profile && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-44">{JSON.stringify(profile, null, 2)}</pre>}
          <div className="section-label">Git History Scan</div>
          <div className="flex gap-2 flex-wrap">
            <input className="input flex-1 min-w-[180px]" value={historyRepo} onChange={(e) => setHistoryRepo(e.target.value)} placeholder="owner/repo" aria-label="Repository (owner/name)" />
            <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.runHistoryScan({ repository: historyRepo }), 'Git history scan completed', setHistoryOut)}>Run history scan</button>
          </div>
          {historyOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(historyOut, null, 2).slice(0, 2000)}</pre>}
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">OSINT Leads</h2>
          <div className="grid grid-cols-3 gap-2">
            <input className="input" value={leadForm.username} onChange={(e) => setLeadForm({ ...leadForm, username: e.target.value })} placeholder="username" aria-label="Username" />
            <select className="input" value={leadForm.risk_level} onChange={(e) => setLeadForm({ ...leadForm, risk_level: e.target.value })} aria-label="Lead risk level"><option>low</option><option>medium</option><option>high</option><option>critical</option></select>
            <input className="input" value={leadForm.notes} onChange={(e) => setLeadForm({ ...leadForm, notes: e.target.value })} placeholder="notes" aria-label="Notes" />
          </div>
          <button className="btn-primary" disabled={!canAnalyst || busy || !leadForm.username} onClick={() => action(() => api.createOsintLead(leadForm), 'OSINT lead saved', setProfile)}>Save OSINT lead</button>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Username</th><th>Risk</th><th>Notes</th><th>Created</th></tr></thead>
              <tbody>
                {leads.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No OSINT leads</td></tr> : leads.map((l: any, i: number) => (
                  <tr key={l.id || i}><td>{l.username || l.github_username || '-'}</td><td><span className="badge badge-medium">{l.risk_level || l.severity || '-'}</span></td><td className="text-[11px] text-dark-muted">{String(l.notes || '-').slice(0, 120)}</td><td className="text-[11px] text-dark-muted">{formatDate(l.created_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border"><h2 className="font-semibold text-dark-text text-sm">Activity Alerts ({alerts.length})</h2></div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>User</th><th>Type</th><th>Severity</th><th>Detected</th></tr></thead>
              <tbody>
                {alerts.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No activity alerts</td></tr> : alerts.slice(0, 25).map((a: any, i: number) => (
                  <tr key={a.id || i}><td>{a.github_username || a.username || '-'}</td><td>{a.event_type || a.type || a.rule_name || '-'}</td><td><span className={`badge badge-${String(a.severity || 'medium').toLowerCase()}`}>{a.severity || '-'}</span></td><td className="text-[11px] text-dark-muted">{formatDate(a.created_at || a.detected_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border"><h2 className="font-semibold text-dark-text text-sm">Recent Activity Events ({activityItems.length})</h2></div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>User</th><th>Event</th><th>Repo</th><th>Time</th></tr></thead>
              <tbody>
                {loading && activityItems.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">Loading...</td></tr> : activityItems.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No activity events</td></tr> : activityItems.slice(0, 25).map((e: any, i: number) => (
                  <tr key={e.id || i}><td>{e.github_username || e.username || '-'}</td><td>{e.event_type || e.type || '-'}</td><td className="text-[11px]">{(e.repo_name || e.repository || '-').toString().slice(0, 60)}</td><td className="text-[11px] text-dark-muted">{formatDate(e.created_at || e.event_time || e.occurred_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

function analysisCount(analytics: any, fallback: number): number {
  if (typeof analytics.total_events === 'number') return analytics.total_events;
  if (typeof analytics.events === 'number') return analytics.events;
  if (typeof analytics.count === 'number') return analytics.count;
  return fallback;
}

export default Activity;
