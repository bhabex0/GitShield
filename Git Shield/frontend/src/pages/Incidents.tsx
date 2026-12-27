import { useState } from 'react';
import { Clock, ShieldAlert } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Incidents() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getIncidents().catch(() => ({ items: [] })),
        api.getSLAReport().catch(() => ({})),
        api.getSLABreaches().catch(() => ({ items: [] })),
        api.getOnCall().catch(() => ({})),
        api.getPostIncidentReviews().catch(() => ({ items: [] })),
      ]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState('');
  const [severity, setSeverity] = useState('high');
  const [ownerTeam, setOwnerTeam] = useState('IRM Team');
  const [review, setReview] = useState({ incident_title: '', severity: 'high', root_cause: '', lessons_learned: '', preventive_actions: '' });
  const incidents: any[] = data?.[0]?.items || [];
  const sla = data?.[1] || {};
  const breaches: any[] = data?.[2]?.items || data?.[2]?.breaches || [];
  const oncall = data?.[3] || {};
  const reviews: any[] = data?.[4]?.items || [];

  const action = async (fn: () => Promise<any>, ok: string) => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try { await fn(); toast.success(ok); reload(); }
    catch (e: any) { toast.error(e?.message || 'Request failed'); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><ShieldAlert className="w-5 h-5 text-primary-400" /> Incident Campaigns, SLA &amp; On-Call</h1>
          <p className="page-subtitle">Coordinated response campaigns, SLA/MTTD/MTTR tracking, on-call rotation, and post-incident reviews.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
        {[
          ['Total findings', sla.total_findings ?? '-'],
          ['SLA breached', sla.findings_breached_sla ?? breaches.length],
          ['Avg MTTR (hrs)', sla.avg_mttr_hours ?? sla.mttr_hours ?? '-'],
          ['Avg MTTD (hrs)', sla.avg_mttd_hours ?? sla.mttd_hours ?? '-'],
          ['On-call', oncall.current?.name || oncall.current_oncall?.name || oncall.name || '-'],
        ].map(([label, value]) => (
          <div key={String(label)} className="track-card flex-col items-start gap-0.5">
            <span className="section-label">{label}</span><span className="text-dark-text text-[11px] truncate max-w-full" title={String(value)}>{String(value)}</span>
          </div>
        ))}
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">Incident Campaigns ({incidents.length})</h2>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Campaign name" aria-label="Campaign name" />
          <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Incident severity"><option>critical</option><option>high</option><option>medium</option><option>low</option></select>
          <input className="input" value={ownerTeam} onChange={(e) => setOwnerTeam(e.target.value)} placeholder="Owner team" aria-label="Owning team" />
          <button className="btn-primary" disabled={!canAnalyst || busy || !name} onClick={() => action(() => api.createIncident({ name, severity, owner_team: ownerTeam, priority: severity, sla_days: 7 }), 'Incident campaign created')}>Create campaign</button>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>ID</th><th>Name</th><th>Priority</th><th>Owner</th><th>Status</th><th>Created</th></tr></thead>
            <tbody>
              {incidents.length === 0 ? <tr><td colSpan={6} className="text-center text-dark-muted py-3">No incident campaigns</td></tr> : incidents.map((c: any) => (
                <tr key={c.id || c.campaign_id}>
                  <td className="font-mono text-[10px]">{c.id || c.campaign_id}</td><td>{c.name || '-'}</td>
                  <td><span className={`badge badge-${String(c.priority || 'medium').toLowerCase()}`}>{c.priority || '-'}</span></td>
                  <td>{c.owner_team || '-'}</td><td>{c.status || '-'}</td>
                  <td className="text-[11px] text-dark-muted">{formatDate(c.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Clock className="w-3.5 h-3.5 text-primary-400" /> SLA Breaches ({breaches.length}) &amp; On-Call</h2>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => api.rotateOnCall(), 'On-call rotation advanced')}>Rotate on-call</button>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Due</th></tr></thead>
              <tbody>
                {breaches.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No SLA breaches</td></tr> : breaches.slice(0, 30).map((b: any, i: number) => (
                  <tr key={b.id || b.finding_id || i}><td>#{b.finding_id || b.id || i}</td><td><span className={`badge badge-${String(b.severity || 'medium').toLowerCase()}`}>{b.severity || '-'}</span></td><td>{b.status || '-'}</td><td className="text-[11px] text-dark-muted">{formatDate(b.sla_due_at || b.due_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-28">{JSON.stringify(oncall, null, 2).slice(0, 900)}</pre>
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Post-Incident Reviews ({reviews.length})</h2>
          <div className="grid grid-cols-2 gap-2">
            <input className="input" value={review.incident_title} onChange={(e) => setReview({ ...review, incident_title: e.target.value })} placeholder="Incident title" aria-label="Incident title" />
            <select className="input" value={review.severity} onChange={(e) => setReview({ ...review, severity: e.target.value })} aria-label="Severity recorded in the review"><option>critical</option><option>high</option><option>medium</option><option>low</option></select>
          </div>
          <input className="input" value={review.root_cause} onChange={(e) => setReview({ ...review, root_cause: e.target.value })} placeholder="Root cause" aria-label="Root cause" />
          <input className="input" value={review.lessons_learned} onChange={(e) => setReview({ ...review, lessons_learned: e.target.value })} placeholder="Lessons learned" aria-label="Lessons learned" />
          <input className="input" value={review.preventive_actions} onChange={(e) => setReview({ ...review, preventive_actions: e.target.value })} placeholder="Preventive actions" aria-label="Preventive actions" />
          <button className="btn-primary" disabled={!canAnalyst || busy || !review.incident_title} onClick={() => action(() => api.createPostIncidentReview(review), 'Post-incident review created')}>Create review</button>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Created</th></tr></thead>
              <tbody>
                {reviews.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No post-incident reviews</td></tr> : reviews.slice(0, 20).map((r: any, i: number) => (
                  <tr key={r.review_id || i}><td>{r.incident_title || '-'}</td><td><span className={`badge badge-${String(r.severity || 'medium').toLowerCase()}`}>{r.severity || '-'}</span></td><td>{r.status || '-'}</td><td className="text-[11px] text-dark-muted">{formatDate(r.created_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Incidents;
