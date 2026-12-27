import { useState } from 'react';
import { RefreshCw, UserX } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Rotation() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getRotationStats().catch(() => ({})),
        api.getRotationCases(200).catch(() => ({ items: [] })),
        api.getAlertSuppressionStats().catch(() => ({})),
        api.getAlertSuppressionEvents(100).catch(() => ({ items: [] })),
        api.getOffboardedUsers().catch(() => ({ items: [] })),
      ]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [caseId, setCaseId] = useState('');
  const [newStatus, setNewStatus] = useState('in_progress');
  const [note, setNote] = useState('');
  const [suppressPayload, setSuppressPayload] = useState('{"severity":"low","rule_id":"test-rule","fingerprint":"abc"}');
  const [out, setOut] = useState<any>(null);
  const stats = data?.[0] || {};
  const cases: any[] = data?.[1]?.items || [];
  const suppressStats = data?.[2] || {};
  const suppressEvents: any[] = data?.[3]?.items || [];
  const offboarded: any[] = data?.[4]?.items || [];

  const action = async (fn: () => Promise<any>, ok: string) => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try { const r = await fn(); setOut(r); toast.success(ok); reload(); }
    catch (e: any) { toast.error(e?.message || 'Request failed'); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><RefreshCw className="w-5 h-5 text-primary-400" /> Credential Rotation, Suppression &amp; Offboarding</h1>
          <p className="page-subtitle">Rotation cases with severity-derived SLA due dates, alert suppression dedup/rate-limit controls, and offboarded user records.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-6 gap-2">
        {[
          ['Rotation cases', stats.total ?? cases.length],
          ['Open', stats.open ?? '-'],
          ['Verification pending', stats.pending_verification ?? '-'],
          ['Suppressed', suppressStats.suppressed ?? suppressStats.total_suppressed ?? '-'],
          ['Rules', suppressStats.rules_loaded ?? suppressStats.rule_count ?? '-'],
          ['Offboarded', offboarded.length],
        ].map(([label, value]) => (
          <div key={String(label)} className="track-card flex-col items-start gap-0.5">
            <span className="section-label">{label}</span><span className="text-dark-text text-[11px]">{String(value)}</span>
          </div>
        ))}
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">Rotation Cases ({cases.length})</h2>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-2">
          <input className="input" value={caseId} onChange={(e) => setCaseId(e.target.value)} placeholder="Case ID" aria-label="Case ID" />
          <input className="input" value={newStatus} onChange={(e) => setNewStatus(e.target.value)} placeholder="Status" aria-label="Status" />
          <input className="input md:col-span-2" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note" aria-label="Note" />
          <button className="btn-primary" disabled={!canAnalyst || busy || !caseId} onClick={() => action(() => api.updateRotationCase(caseId, newStatus, note), 'Rotation case updated')}>Update case</button>
        </div>
        {out && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-32">{JSON.stringify(out, null, 2).slice(0, 1200)}</pre>}
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Case</th><th>Credential</th><th>Provider</th><th>Severity</th><th>Status</th><th>Due</th><th>Owner</th></tr></thead>
            <tbody>
              {cases.length === 0 ? <tr><td colSpan={7} className="text-center text-dark-muted py-3">No rotation cases</td></tr> : cases.slice(0, 50).map((c: any) => (
                <tr key={c.case_id}>
                  <td className="font-mono text-[10px]">{c.case_id}</td><td>{c.credential_type || '-'}</td><td>{c.provider || '-'}</td>
                  <td><span className={`badge badge-${String(c.severity || 'medium').toLowerCase()}`}>{c.severity || '-'}</span></td>
                  <td>{c.status || '-'}</td><td className="text-[11px] text-dark-muted">{formatDate(c.due_at)}</td><td>{c.owner || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Alert Suppression ({suppressEvents.length} event(s))</h2>
          <textarea className="input font-mono text-[10px]" rows={2} value={suppressPayload} onChange={(e) => setSuppressPayload(e.target.value)} aria-label="Suppression payload" />
          <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => { let payload: any; try { payload = JSON.parse(suppressPayload); } catch { throw new Error('Invalid JSON payload'); } return api.testAlertSuppression(payload); }, 'Suppression test completed')}>Test suppression pipeline</button>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Rule</th><th>Decision</th><th>Reason</th><th>Time</th></tr></thead>
              <tbody>
                {suppressEvents.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No suppression events</td></tr> : suppressEvents.slice(0, 25).map((e: any, i: number) => (
                  <tr key={e.id || i}><td>{e.rule_id || e.fingerprint || '-'}</td><td><span className="badge badge-info">{e.decision || e.action || '-'}</span></td><td className="text-[11px] text-dark-muted">{e.reason || '-'}</td><td className="text-[11px] text-dark-muted">{formatDate(e.created_at || e.event_time)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><UserX className="w-3.5 h-3.5 text-primary-400" /> Offboarded Users ({offboarded.length})</h2>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Username</th><th>Email</th><th>Department</th><th>Offboarded</th></tr></thead>
              <tbody>
                {offboarded.length === 0 ? <tr><td colSpan={4} className="text-center text-dark-muted py-3">No offboarded users</td></tr> : offboarded.slice(0, 40).map((u: any, i: number) => (
                  <tr key={u.id || i}><td>{u.github_username || u.username || '-'}</td><td>{u.email || '-'}</td><td>{u.department || '-'}</td><td className="text-[11px] text-dark-muted">{formatDate(u.offboarded_at || u.updated_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Rotation;
