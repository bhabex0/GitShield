import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, CheckCircle, ExternalLink, Wrench } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate, formatSeverity, getSeverityColor } from '../types';

const STATUSES = ['new', 'triaged', 'notified', 'remediated', 'false_positive', 'reopened', 'accepted_risk'];

export function FindingDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const { data: finding, loading, error, reload } = useApiData(() => api.getFinding(id as string), [id]);
  const [status, setStatus] = useState('');
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);

  if (loading) return <div className="text-dark-muted">Loading finding...</div>;
  if (error || !finding) {
    return (
      <div className="space-y-3">
        <button className="btn-secondary" onClick={() => navigate('/findings')}>
          <ArrowLeft className="w-4 h-4" /> Back
        </button>
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error || 'Finding not found'}</div>
      </div>
    );
  }

  const item = finding.finding || finding;

  const updateStatus = async () => {
    if (!status) return;
    setBusy(true);
    try {
      await api.updateFinding(item.id, { status });
      toast.success('Finding updated');
      reload();
    } catch {
      // handled by client
    } finally {
      setBusy(false);
    }
  };

  const remediate = async () => {
    setBusy(true);
    try {
      await api.remediateFinding(item.id, notes);
      toast.success('Remediation request submitted');
      reload();
    } catch {
      // handled by client
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <button className="btn-secondary" onClick={() => navigate('/findings')}>
        <ArrowLeft className="w-4 h-4" /> Back to findings
      </button>

      <div className="card p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-dark-text">{item.rule_name || item.rule_id || `Finding #${item.id}`}</h1>
            <p className="text-sm text-dark-muted">
              {item.category} · {item.rule_id}
            </p>
          </div>
          <span className="badge text-base" style={{ color: getSeverityColor(item.severity) }}>
            {formatSeverity(item.severity)} · risk {item.risk_score ?? '-'}
          </span>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <p className="text-xs uppercase text-dark-muted">Repository</p>
            <p className="text-dark-text">{item.repo_full_name || item.repo || '-'}</p>
          </div>
          <div>
            <p className="text-xs uppercase text-dark-muted">Author</p>
            <p className="text-dark-text">{item.github_username || item.company_user_id || '-'}</p>
          </div>
          <div>
            <p className="text-xs uppercase text-dark-muted">File</p>
            <p className="text-dark-text break-all">{item.file_path || '-'}</p>
          </div>
          <div>
            <p className="text-xs uppercase text-dark-muted">Status</p>
            <p className="text-dark-text capitalize">{String(item.status || '').replace(/_/g, ' ')}</p>
          </div>
          <div>
            <p className="text-xs uppercase text-dark-muted">First seen</p>
            <p className="text-dark-text">{formatDate(item.first_seen_at)}</p>
          </div>
          <div>
            <p className="text-xs uppercase text-dark-muted">Last seen</p>
            <p className="text-dark-text">{formatDate(item.last_seen_at)}</p>
          </div>
          {item.html_url && (
            <div className="md:col-span-2">
              <a href={item.html_url} target="_blank" rel="noreferrer" className="text-primary-400 hover:underline inline-flex items-center gap-1">
                Open in GitHub <ExternalLink className="w-4 h-4" />
              </a>
            </div>
          )}
        </div>

        {item.evidence_redacted && (
          <div>
            <p className="text-xs uppercase text-dark-muted mb-1">Redacted evidence</p>
            <pre className="p-3 rounded-lg bg-dark-bg border border-dark-border text-xs text-dark-text overflow-x-auto whitespace-pre-wrap">
              {item.evidence_redacted}
            </pre>
          </div>
        )}
      </div>

      {canWrite ? (
        <div className="card p-6 grid gap-6 md:grid-cols-2">
          <div className="space-y-3">
            <h2 className="font-semibold text-dark-text">Update status</h2>
            <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Finding status">
              <option value="">Choose new status...</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
            <button className="btn-primary" disabled={!status || busy} onClick={updateStatus}>
              <CheckCircle className="w-4 h-4" /> Save status
            </button>
          </div>
          <div className="space-y-3">
            <h2 className="font-semibold text-dark-text">Remediation</h2>
            <p className="text-xs text-dark-muted">
              This records a remediation action against the finding. Automated secret removal/rotation depends on external integrations.
            </p>
            <textarea
              className="input h-24"
              placeholder="Remediation notes (what was rotated/removed)"
              value={notes}
              onChange={(e) => setNotes(e.target.value)} aria-label="Remediation notes (what was rotated/removed)" />
            <div className="flex gap-2">
              <button className="btn-primary" disabled={busy} onClick={remediate}>
                <Wrench className="w-4 h-4" /> Record remediation
              </button>
              <Link to={`/remediation/${item.id}`} className="btn-secondary">
                Open remediation page
              </Link>
            </div>
          </div>
        </div>
      ) : (
        <p className="text-xs text-dark-muted">Viewer role: status changes and remediation require analyst/admin access.</p>
      )}
    </div>
  );
}

export default FindingDetail;
