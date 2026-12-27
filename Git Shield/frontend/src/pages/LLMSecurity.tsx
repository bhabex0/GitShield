import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';

export function LLMSecurity() {
  const { data: dashboard, loading, error } = useApiData(() => api.getEnterpriseDashboard(), []);
  const { data: evidence } = useApiData(() => api.getEvidenceSummary(), []);

  const llm = dashboard?.llm_security || {};
  const bySeverity = llm.by_severity || {};
  const byThreat = llm.by_threat_type || {};

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">LLM Security</h1>
        <p className="text-sm text-dark-muted">
          Findings from heuristics/regex detection over scanned repositories and tracked prompts. No model call is made from this page.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {loading && !dashboard ? (
        <div className="text-dark-muted">Loading LLM security data...</div>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              ['LLM findings', llm.total_findings ?? 0],
              ['Interactions', llm.total_interactions ?? 0],
              ['Known prompts', llm.known_prompts ?? 0],
              ['Evidence entries', evidence?.total_entries ?? evidence?.entries ?? 0],
            ].map(([label, value]) => (
              <div key={String(label)} className="card p-4">
                <p className="text-2xl font-bold text-dark-text">{String(value)}</p>
                <p className="text-xs text-dark-muted">{label}</p>
              </div>
            ))}
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3">By severity</h2>
              {Object.keys(bySeverity).length === 0 ? (
                <p className="text-sm text-dark-muted">No data.</p>
              ) : (
                <ul className="space-y-2 text-sm">
                  {Object.entries(bySeverity).map(([k, v]) => (
                    <li key={k} className="flex justify-between"><span className="capitalize">{k}</span><span>{String(v)}</span></li>
                  ))}
                </ul>
              )}
            </div>
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3">By threat type</h2>
              {Object.keys(byThreat).length === 0 ? (
                <p className="text-sm text-dark-muted">No data.</p>
              ) : (
                <ul className="space-y-2 text-sm">
                  {Object.entries(byThreat).map(([k, v]) => (
                    <li key={k} className="flex justify-between"><span>{k.replace(/_/g, ' ')}</span><span>{String(v)}</span></li>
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

export default LLMSecurity;
