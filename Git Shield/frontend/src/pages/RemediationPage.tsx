import { useEffect, useState, FormEvent } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, Wrench } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatSeverity } from '../types';

export function RemediationPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const { data: finding, loading, error, reload } = useApiData(
    () => (id ? api.getFinding(id) : Promise.resolve(null)),
    [id]
  );
  const [findingId, setFindingId] = useState(id || '');
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);

  useEffect(() => {
    if (id) setFindingId(id);
  }, [id]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!findingId.trim()) return;
    setBusy(true);
    setResult(null);
    try {
      const res = await api.remediateFinding(Number(findingId), notes);
      setResult(res);
      toast.success(res?.message || 'Remediation action recorded');
      if (id) reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const item = finding?.finding || finding;

  return (
    <div className="space-y-5 max-w-3xl">
      <button className="btn-secondary" onClick={() => navigate(id ? `/findings/${id}` : '/remediation')}>
        <ArrowLeft className="w-4 h-4" /> {id ? 'Back to finding' : 'Back to remediation'}
      </button>

      <div>
        <h1 className="text-2xl font-bold text-dark-text">AI / Guided Remediation</h1>
        <p className="text-sm text-dark-muted">
          Creates a persisted remediation action for a finding. GitShield does not mutate repositories directly; a configured
          remediation webhook can trigger external automation.
        </p>
      </div>

      {id && loading && <p className="text-sm text-dark-muted">Loading finding...</p>}
      {id && error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {item && (
        <div className="card p-5 space-y-1">
          <p className="text-xs text-dark-muted">Finding #{item.id}</p>
          <h2 className="font-semibold text-dark-text">{item.rule_name || item.rule_id}</h2>
          <p className="text-sm text-dark-muted">
            {formatSeverity(item.severity)} · {item.repo_full_name || item.repo || '-'} · {item.file_path}
          </p>
          {item.evidence_redacted && (
            <pre className="mt-2 p-3 rounded-lg bg-dark-bg border border-dark-border text-xs overflow-x-auto whitespace-pre-wrap">
              {item.evidence_redacted}
            </pre>
          )}
        </div>
      )}

      {canWrite ? (
        <form onSubmit={submit} className="card p-5 space-y-3">
          <div>
            <label className="label" htmlFor="lbl-finding-id">Finding ID</label>
            <input className="input w-40" value={findingId} onChange={(e) => setFindingId(e.target.value)} placeholder="123" id="lbl-finding-id" />
          </div>
          <div>
            <label className="label" htmlFor="lbl-remediation-notes">Remediation notes</label>
            <textarea className="input h-28" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Describe the fix/rotation performed" id="lbl-remediation-notes" />
          </div>
          <button className="btn-primary" disabled={busy || !findingId.trim()}>
            <Wrench className="w-4 h-4" /> {busy ? 'Submitting...' : 'Create remediation action'}
          </button>
        </form>
      ) : (
        <p className="text-xs text-dark-muted">Analyst or admin access is required to create remediation actions.</p>
      )}

      {result && (
        <div className="card p-5 space-y-2">
          <h2 className="font-semibold text-dark-text">Result</h2>
          <pre className="p-3 rounded-lg bg-dark-bg border border-dark-border text-xs overflow-x-auto">{JSON.stringify(result, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}

export default RemediationPage;
