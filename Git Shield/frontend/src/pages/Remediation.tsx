import { useState, FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Remediation() {
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const { data, loading, error, reload } = useApiData(() => api.getRemediationActions(), []);
  const actions: any[] = data?.items || [];
  const [findingId, setFindingId] = useState('');
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);

  const run = async (e: FormEvent) => {
    e.preventDefault();
    if (!findingId.trim()) return;
    setBusy(true);
    try {
      const res = await api.remediateFinding(Number(findingId), notes);
      toast.success(res?.message || `Remediation action created (${res?.status || 'recorded'})`);
      setFindingId('');
      setNotes('');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">Remediation</h1>
        <p className="text-sm text-dark-muted">
          Remediation actions are persisted with an audit trail. Automated execution only occurs when a remediation webhook is configured; otherwise actions are marked manual_required.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {canWrite && (
        <form onSubmit={run} className="card p-5 flex flex-wrap items-end gap-3">
          <div>
            <label className="label" htmlFor="lbl-finding-id">Finding ID</label>
            <input className="input w-32" value={findingId} onChange={(e) => setFindingId(e.target.value)} placeholder="123" id="lbl-finding-id" />
          </div>
          <div className="flex-1 min-w-[220px]">
            <label className="label" htmlFor="lbl-notes">Notes</label>
            <input className="input" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Rotated key, removed file, etc." id="lbl-notes" />
          </div>
          <button className="btn-primary" type="submit" disabled={busy || !findingId.trim()}>
            {busy ? 'Submitting...' : 'Create action'}
          </button>
        </form>
      )}

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Finding</th>
              <th>Rule</th>
              <th>Repository</th>
              <th>Status</th>
              <th>Detail</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {loading && actions.length === 0 ? (
              <tr><td colSpan={7} className="py-8 text-center text-dark-muted">Loading remediation actions...</td></tr>
            ) : actions.length === 0 ? (
              <tr><td colSpan={7} className="py-8 text-center text-dark-muted">No remediation actions yet.</td></tr>
            ) : (
              actions.map((a) => (
                <tr key={a.id}>
                  <td>{a.id}</td>
                  <td><Link to={`/findings/${a.finding_id}`} className="text-primary-400 hover:underline">#{a.finding_id}</Link></td>
                  <td>{a.rule_name || '-'}</td>
                  <td className="text-dark-muted">{a.repo_full_name || '-'}</td>
                  <td className="capitalize">{String(a.status || '').replace(/_/g, ' ')}</td>
                  <td className="text-xs text-dark-muted max-w-md">{a.detail || a.notes || a.error || '-'}</td>
                  <td className="text-xs text-dark-muted">{formatDate(a.created_at)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default Remediation;
