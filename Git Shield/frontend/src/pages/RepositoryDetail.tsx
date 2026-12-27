import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatDate, formatSeverity, getSeverityColor } from '../types';

export function RepositoryDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data, loading, error } = useApiData(() => api.getRepository(id as string), [id]);

  if (loading) return <div className="text-dark-muted">Loading repository...</div>;
  if (error || !data?.repository) {
    return (
      <div className="space-y-3">
        <button className="btn-secondary" onClick={() => navigate('/repositories')}>
          <ArrowLeft className="w-4 h-4" /> Back
        </button>
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error || 'Repository not found'}</div>
      </div>
    );
  }

  const repo = data.repository;
  const findings: any[] = data.findings || [];
  const scans: any[] = data.scans || [];

  return (
    <div className="space-y-5">
      <button className="btn-secondary" onClick={() => navigate('/repositories')}>
        <ArrowLeft className="w-4 h-4" /> Back to repositories
      </button>

      <div className="card p-6">
        <h1 className="text-2xl font-bold text-dark-text">{repo.repo_full_name}</h1>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4 text-sm">
          <div><p className="text-dark-muted">Owner</p><p>{repo.github_username || repo.company_user_id || '-'}</p></div>
          <div><p className="text-dark-muted">Visibility</p><p>{repo.visibility || '-'}</p></div>
          <div><p className="text-dark-muted">Default branch</p><p>{repo.default_branch || '-'}</p></div>
          <div><p className="text-dark-muted">Findings</p><p>{repo.finding_count ?? 0} ({repo.open_finding_count ?? 0} open)</p></div>
        </div>
      </div>

      <div className="card p-5">
        <h2 className="font-semibold text-dark-text mb-3">Findings</h2>
        <div className="table-container">
          <table className="table">
            <thead>
              <tr><th>Severity</th><th>Rule</th><th>File</th><th>Status</th><th>Risk</th></tr>
            </thead>
            <tbody>
              {findings.length === 0 ? (
                <tr><td colSpan={5} className="py-6 text-center text-dark-muted">No findings for this repository.</td></tr>
              ) : (
                findings.map((f) => (
                  <tr key={f.id}>
                    <td><span style={{ color: getSeverityColor(f.severity) }}>{formatSeverity(f.severity)}</span></td>
                    <td><Link to={`/findings/${f.id}`} className="text-primary-400 hover:underline">{f.rule_name || f.rule_id}</Link></td>
                    <td className="text-xs text-dark-muted">{f.file_path}</td>
                    <td className="capitalize">{String(f.status || '').replace(/_/g, ' ')}</td>
                    <td>{f.risk_score ?? '-'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card p-5">
        <h2 className="font-semibold text-dark-text mb-3">Linked scans</h2>
        {scans.length === 0 ? (
          <p className="text-sm text-dark-muted">No linked scans.</p>
        ) : (
          <ul className="space-y-2 text-sm">
            {scans.map((s) => (
              <li key={s.id}>
                <Link to={`/scans/${s.id}`} className="text-primary-400 hover:underline">Scan #{s.id}</Link>
                <span className="text-dark-muted"> · {s.status} · {formatDate(s.started_at)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

export default RepositoryDetail;
