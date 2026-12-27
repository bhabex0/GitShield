import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';

export function AttackPaths() {
  const { data: dashboard, loading, error } = useApiData(() => api.getEnterpriseDashboard(), []);
  const paths = dashboard?.attack_paths || {};
  const pathItems: any[] = paths.paths || [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">Attack Paths</h1>
        <p className="text-sm text-dark-muted">
          Graph paths derived from real finding and repository relationships. Empty graphs are reported as empty rather than fabricated.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {loading && !dashboard ? (
        <div className="text-dark-muted">Loading attack paths...</div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4">
            <div className="card p-4">
              <p className="text-2xl font-bold text-dark-text">{paths.total ?? 0}</p>
              <p className="text-xs text-dark-muted">Total paths</p>
            </div>
            <div className="card p-4">
              <p className="text-2xl font-bold text-dark-text">{paths.high_risk ?? 0}</p>
              <p className="text-xs text-dark-muted">High-risk paths</p>
            </div>
          </div>

          {paths.note && <div className="card p-4 text-xs text-dark-muted">{paths.note}</div>}

          <div className="table-container">
            <table className="table">
              <thead>
                <tr><th>Risk</th><th>Source</th><th>Target</th><th>Nodes</th></tr>
              </thead>
              <tbody>
                {pathItems.length === 0 ? (
                  <tr><td colSpan={4} className="py-8 text-center text-dark-muted">No attack paths available.</td></tr>
                ) : (
                  pathItems.map((p: any, i: number) => (
                    <tr key={p.id ?? i}>
                      <td>{p.risk_score ?? p.risk ?? '-'}</td>
                      <td>{p.source || p.start || '-'}</td>
                      <td>{p.target || p.end || '-'}</td>
                      <td className="text-xs text-dark-muted">{Array.isArray(p.nodes) ? p.nodes.join(' → ') : p.path || '-'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

export default AttackPaths;
