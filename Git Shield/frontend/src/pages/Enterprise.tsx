import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, Play } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Enterprise() {
  const { hasRole } = useAuthStore();
  const canAnalyze = hasRole('analyst');
  const { data: dashboard, loading, error, reload } = useApiData(() => api.getEnterpriseDashboard(), []);
  const { data: tools } = useApiData(() => api.getSprint1ToolsStatus(), []);
  const { data: statusData } = useApiData(() => api.getEnterpriseStatus().catch(() => ({})), []);
  const { data: scansData, reload: reloadScans } = useApiData(() => api.getEnterpriseScans(20).catch(() => ({ items: [] })), []);
  const [repo, setRepo] = useState('');
  const [scanResult, setScanResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const toolMap = tools?.tools || {};
  const ext = statusData || {};
  const scans: any[] = scansData?.items || [];

  const runScan = async () => {
    setBusy(true);
    try {
      const res = await api.runEnterpriseScan(repo.trim() ? { repo: repo.trim() } : {});
      setScanResult(res);
      toast.success('Enterprise scan complete');
      reload();
      reloadScans();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const tracks: [string, string, string][] = [
    ['DSPM assets', String(ext.dspm?.assets ?? 0), '/dspm'],
    ['Graph nodes / edges', `${ext.graph?.nodes ?? 0} / ${ext.graph?.edges ?? 0}`, '/graph'],
    ['Vector collections', String(ext.vector?.collections ?? 0), '/vector'],
    ['UEBA baselines', String(ext.ueba?.baselines ?? 0), '/ueba'],
    ['eBPF mode', String(ext.ebpf?.mode || 'stopped'), '/ebpf'],
    ['Policies', `${ext.policies?.count ?? 0} · OPA ${ext.policies?.opa_available ? 'on' : 'off'}`, '/policies'],
    ['AI remediation', String(ext.ai_remediation?.mode || 'advisory'), '/ai-remediation'],
    ['GitHub App', ext.github_app?.configured ? 'configured' : 'not configured', '/platform'],
    ['PagerDuty', ext.pagerduty?.configured ? 'configured' : 'not configured', '/platform'],
    ['GraphQL', ext.graphql?.available ? 'available' : 'not enabled', '/platform'],
  ];

  return (
    <div className="space-y-4">
      <div>
        <h1 className="page-title">Enterprise Suite</h1>
        <p className="page-subtitle">
          Aggregated enterprise posture: ASPM, compliance evidence, supply chain, LLM security, attack paths, and scan tracking.
        </p>
      </div>

      {error && <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs">{error}</div>}

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5">
          <Activity className="w-3.5 h-3.5 text-primary-400" /> Runtime &amp; integration status
        </h2>
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-2">
          {tracks.map(([label, value, to]) => (
            <Link key={label} to={to} className="track-card hover:border-primary-500/50 transition-colors">
              <span className="text-dark-muted truncate">{label}</span>
              <span className="text-dark-text font-medium truncate max-w-[55%]" title={value}>{value}</span>
            </Link>
          ))}
        </div>
      </div>

      <div className="card p-4">
        <h2 className="font-semibold text-dark-text mb-2 text-sm">Scanner availability</h2>
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-4 gap-1.5 text-[11px]">
          {Object.keys(toolMap).length === 0 ? (
            <p className="text-dark-muted">Tool status unavailable (requires analyst access).</p>
          ) : (
            Object.entries(toolMap).map(([name, available]) => (
              <div key={name} className="flex items-center justify-between p-1.5 px-2 rounded bg-dark-bg border border-dark-border">
                <span>{name}</span>
                <span className={available ? 'text-green-400' : 'text-red-400'}>{available ? 'available' : 'missing'}</span>
              </div>
            ))
          )}
        </div>
      </div>

      {canAnalyze ? (
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Run enterprise scan</h2>
          <div className="flex flex-wrap gap-2">
            <input className="input flex-1 min-w-[200px]" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo (optional)" aria-label="Repository (owner/name)" />
            <button className="btn-primary" onClick={runScan} disabled={busy}>
              <Play className="w-3.5 h-3.5" /> {busy ? 'Scanning...' : 'Run scan'}
            </button>
          </div>
          {scanResult && (
            <pre className="p-2.5 rounded-lg bg-dark-bg border border-dark-border text-[11px] overflow-x-auto max-h-64">
              {JSON.stringify(scanResult, null, 2)}
            </pre>
          )}
        </div>
      ) : (
        <p className="text-[11px] text-dark-muted">Analyst role required to run enterprise scans.</p>
      )}

      {loading && !dashboard ? (
        <div className="text-dark-muted text-xs">Loading enterprise dashboard...</div>
      ) : dashboard ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {[
            ['ASPM', dashboard.aspm?.summary],
            ['Compliance', dashboard.compliance?.summary],
            ['Supply chain', dashboard.supply_chain?.summary],
            ['LLM security', dashboard.llm_security],
            ['Attack paths', { total: dashboard.attack_paths?.total, high_risk: dashboard.attack_paths?.high_risk }],
          ].map(([title, value]) => (
            <div key={String(title)} className="card p-4">
              <h2 className="font-semibold text-dark-text mb-2 text-sm">{String(title)}</h2>
              {value && typeof value === 'object' ? (
                <ul className="text-[11px] space-y-0.5">
                  {Object.entries(value as Record<string, any>)
                    .filter(([, v]) => typeof v !== 'object')
                    .slice(0, 8)
                    .map(([k, v]) => (
                      <li key={k} className="flex justify-between gap-2">
                        <span className="text-dark-muted">{k.replace(/_/g, ' ')}</span>
                        <span>{String(v)}</span>
                      </li>
                    ))}
                </ul>
              ) : (
                <p className="text-[11px] text-dark-muted">No data.</p>
              )}
            </div>
          ))}
        </div>
      ) : null}

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm">Enterprise scan tracking</h2>
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-dark-muted">{scans.length} scan(s)</span>
            <button className="btn-secondary !px-2 !py-1" onClick={reloadScans}>Refresh</button>
          </div>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Scan</th><th>Status</th><th>Started</th><th>Completed</th><th>Summary</th></tr></thead>
            <tbody>
              {scans.length === 0 ? (
                <tr><td colSpan={5} className="text-center text-dark-muted py-5">No enterprise scans recorded yet.</td></tr>
              ) : scans.map((sc, i) => (
                <tr key={sc.scan_id || i}>
                  <td className="font-mono text-[10px]">{String(sc.scan_id || '-').slice(0, 20)}</td>
                  <td><span className="badge badge-info">{sc.status || 'unknown'}</span></td>
                  <td className="text-dark-muted text-[11px]">{formatDate(sc.started_at)}</td>
                  <td className="text-dark-muted text-[11px]">{formatDate(sc.completed_at)}</td>
                  <td className="text-dark-muted text-[11px]">{JSON.stringify(sc.summary || {}).slice(0, 140)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Enterprise;
