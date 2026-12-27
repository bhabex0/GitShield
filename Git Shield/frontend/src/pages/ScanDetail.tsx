import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatDate, formatSeverity, getSeverityColor } from '../types';

export function ScanDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data, loading, error } = useApiData(() => api.getScan(id as string), [id]);

  if (loading) return <div className="text-dark-muted">Loading scan...</div>;
  if (error || !data?.scan) {
    return (
      <div className="space-y-3">
        <button className="btn-secondary" onClick={() => navigate('/scans')}>
          <ArrowLeft className="w-4 h-4" /> Back to scans
        </button>
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error || 'Scan not found'}</div>
      </div>
    );
  }

  const scan = data.scan;
  const findings: any[] = data.findings || [];

  return (
    <div className="space-y-5">
      <button className="btn-secondary" onClick={() => navigate('/scans')}>
        <ArrowLeft className="w-4 h-4" /> Back to scans
      </button>

      <div className="card p-6">
        <h1 className="text-2xl font-bold text-dark-text">Scan #{scan.id}</h1>
        <p className="text-sm text-dark-muted">{scan.scan_uuid}</p>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4 text-sm">
          <div><p className="text-dark-muted">Status</p><p className="capitalize">{scan.status}</p></div>
          <div><p className="text-dark-muted">Started</p><p>{formatDate(scan.started_at)}</p></div>
          <div><p className="text-dark-muted">Completed</p><p>{scan.completed_at ? formatDate(scan.completed_at) : '-'}</p></div>
          <div><p className="text-dark-muted">Findings</p><p>{scan.total_findings ?? 0}</p></div>
          <div><p className="text-dark-muted">Users</p><p>{scan.total_users ?? 0}</p></div>
          <div><p className="text-dark-muted">Repositories</p><p>{scan.total_repos ?? 0}</p></div>
          <div><p className="text-dark-muted">Files</p><p>{scan.total_files ?? 0}</p></div>
          <div><p className="text-dark-muted">Error</p><p>{scan.error || '-'}</p></div>
        </div>
      </div>

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Rule</th>
              <th>Repository</th>
              <th>File</th>
              <th>Status</th>
              <th>First seen</th>
            </tr>
          </thead>
          <tbody>
            {findings.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-dark-muted">
                  No findings linked to this scan record.
                </td>
              </tr>
            ) : (
              findings.map((f) => (
                <tr key={f.id}>
                  <td><span style={{ color: getSeverityColor(f.severity) }}>{formatSeverity(f.severity)}</span></td>
                  <td><Link to={`/findings/${f.id}`} className="text-primary-400 hover:underline">{f.rule_name || f.rule_id}</Link></td>
                  <td className="text-dark-muted">{f.repo_full_name || '-'}</td>
                  <td className="text-dark-muted text-xs">{f.file_path}</td>
                  <td className="capitalize">{String(f.status || '').replace(/_/g, ' ')}</td>
                  <td className="text-dark-muted text-xs">{formatDate(f.first_seen_at)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default ScanDetail;
