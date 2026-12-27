import { useState } from 'react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function SupplyChain() {
  const { hasRole } = useAuthStore();
  const canAnalyze = hasRole('analyst');
  const { data: dashboard, loading, error, reload } = useApiData(() => api.getEnterpriseDashboard(), []);
  const { data: tools } = useApiData(() => api.getSprint1ToolsStatus(), []);
  const [busy, setBusy] = useState(false);
  const [repo, setRepo] = useState('');

  const sc = dashboard?.supply_chain || {};
  const summary = sc.summary || {};
  const findings: any[] = sc.findings || [];
  const toolStatus = tools?.tools || {};

  const runScan = async () => {
    setBusy(true);
    try {
      const res = await api.runSprint1Scan(repo.trim() ? { repo: repo.trim() } : {});
      toast.success(res?.message || 'Supply chain scan complete');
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
        <h1 className="text-2xl font-bold text-dark-text">Supply Chain</h1>
        <p className="text-sm text-dark-muted">SBOM, container, and dependency signals. External tool availability is reported below, not assumed.</p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      <div className="card p-5">
        <h2 className="font-semibold text-dark-text mb-2">Scanner availability</h2>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-sm">
          {Object.keys(toolStatus).length === 0 ? (
            <p className="text-dark-muted">Tool status unavailable.</p>
          ) : (
            Object.entries(toolStatus).map(([name, available]) => (
              <div key={name} className="flex items-center justify-between p-2 rounded bg-dark-bg border border-dark-border">
                <span>{name}</span>
                <span className={available ? 'text-green-400' : 'text-red-400'}>{available ? 'available' : 'missing'}</span>
              </div>
            ))
          )}
        </div>
        <p className="text-xs text-dark-muted mt-2">
          Missing binaries are surfaced truthfully: scans continue with the built-in scanners only.
        </p>
      </div>

      {canAnalyze && (
        <div className="card p-5 flex flex-wrap items-end gap-2">
          <div className="flex-1 min-w-[200px]">
            <label className="label" htmlFor="lbl-repository-or-path-optional">Repository or path (optional)</label>
            <input className="input" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo" id="lbl-repository-or-path-optional" />
          </div>
          <button className="btn-primary" onClick={runScan} disabled={busy}>{busy ? 'Scanning...' : 'Run supply-chain scan'}</button>
        </div>
      )}

      {loading && !dashboard ? (
        <div className="text-dark-muted">Loading supply chain data...</div>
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

          <div className="table-container">
            <table className="table">
              <thead>
                <tr><th>Severity</th><th>Type</th><th>Package / Rule</th><th>Details</th></tr>
              </thead>
              <tbody>
                {findings.length === 0 ? (
                  <tr><td colSpan={4} className="py-8 text-center text-dark-muted">No supply-chain findings recorded.</td></tr>
                ) : (
                  findings.map((f: any, i: number) => (
                    <tr key={f.id ?? i}>
                      <td>{f.severity || '-'}</td>
                      <td>{f.type || f.category || '-'}</td>
                      <td>{f.package || f.rule_name || f.name || f.id || '-'}</td>
                      <td className="text-xs text-dark-muted">{f.details || f.description || f.file_path || '-'}</td>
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

export default SupplyChain;
