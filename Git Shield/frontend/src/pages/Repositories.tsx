import { Link } from 'react-router-dom';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatDate } from '../types';

export function Repositories() {
  const { data, loading, error } = useApiData(() => api.getRepositories(), []);
  const repos: any[] = data?.items || [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">Repositories</h1>
        <p className="text-sm text-dark-muted">{data?.total ?? repos.length} repository record(s) discovered from monitored GitHub activity.</p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Repository</th>
              <th>Owner</th>
              <th>Visibility</th>
              <th>Findings</th>
              <th>Open</th>
              <th>Critical / High</th>
              <th>Last scanned</th>
            </tr>
          </thead>
          <tbody>
            {loading && repos.length === 0 ? (
              <tr><td colSpan={7} className="py-8 text-center text-dark-muted">Loading repositories...</td></tr>
            ) : repos.length === 0 ? (
              <tr><td colSpan={7} className="py-8 text-center text-dark-muted">No repositories discovered yet.</td></tr>
            ) : (
              repos.map((r) => (
                <tr key={r.id}>
                  <td>
                    <Link to={`/repositories/${r.id}`} className="text-primary-400 hover:underline">{r.repo_full_name}</Link>
                    {r.html_url && (
                      <a href={r.html_url} target="_blank" rel="noreferrer" className="block text-xs text-dark-muted hover:underline">{r.html_url}</a>
                    )}
                  </td>
                  <td className="text-dark-muted">{r.github_username || r.company_user_id || '-'}</td>
                  <td className="text-dark-muted">{r.visibility || '-'}</td>
                  <td>{r.finding_count ?? 0}</td>
                  <td>{r.open_finding_count ?? 0}</td>
                  <td>{r.critical_count ?? 0} / {r.high_count ?? 0}</td>
                  <td className="text-dark-muted text-xs">{r.last_scanned_at ? formatDate(r.last_scanned_at) : '-'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default Repositories;
