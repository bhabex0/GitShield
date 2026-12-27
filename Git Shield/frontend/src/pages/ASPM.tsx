import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';

export function ASPM() {
  const { data: dashboard, loading, error } = useApiData(() => api.getEnterpriseDashboard(), []);
  const aspm = dashboard?.aspm || {};
  const summary = aspm.summary || {};
  const topFindings: any[] = aspm.top_findings || [];
  const topAssets: any[] = aspm.top_assets || [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">ASPM</h1>
        <p className="text-sm text-dark-muted">Application security posture aggregated from findings, repositories, and monitored users.</p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {loading && !dashboard ? (
        <div className="text-dark-muted">Loading ASPM posture...</div>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {Object.entries(summary).slice(0, 4).map(([k, v]) => (
              <div key={k} className="card p-4">
                <p className="text-2xl font-bold text-dark-text">{typeof v === 'number' ? v : String(v)}</p>
                <p className="text-xs text-dark-muted">{k.replace(/_/g, ' ')}</p>
              </div>
            ))}
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3">Top assets</h2>
              {topAssets.length === 0 ? <p className="text-sm text-dark-muted">No asset data.</p> : (
                <ul className="space-y-2 text-sm">
                  {topAssets.map((a: any, i: number) => (
                    <li key={i} className="flex justify-between"><span>{a.asset || a.name || a.repo || JSON.stringify(a)}</span><span>{a.findings ?? a.count ?? ''}</span></li>
                  ))}
                </ul>
              )}
            </div>
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3">Top findings</h2>
              {topFindings.length === 0 ? <p className="text-sm text-dark-muted">No findings.</p> : (
                <ul className="space-y-2 text-sm">
                  {topFindings.map((f: any, i: number) => (
                    <li key={f.id ?? i} className="flex justify-between gap-2">
                      <span className="truncate">{f.rule_name || f.rule_id || f.title || JSON.stringify(f)}</span>
                      <span className="text-dark-muted">{f.severity}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export default ASPM;
