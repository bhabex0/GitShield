import { useState } from 'react';
import { Bell, Github, Network, Server } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Platform() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getGithubAppStatus().catch(() => ({})),
        api.getPagerDutyStatus().catch(() => ({})),
        api.getGraphqlStatus().catch(() => ({})),
        api.getEnterpriseStatus().catch(() => ({})),
        api.getEnterpriseScans(20).catch(() => ({ items: [] })),
      ]),
    []
  );
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const gh = data?.[0] || {};
  const pd = data?.[1] || {};
  const gql = data?.[2] || {};
  const ext = data?.[3] || {};
  const scans: any[] = data?.[4]?.items || [];

  const listInstallations = async () => {
    if (!canAnalyst) {
      toast.error('Analyst role required to list GitHub App installations');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.listGithubAppInstallations();
      setMessage(`Installations: ${JSON.stringify(res.installations || []).slice(0, 500)}`);
      toast.success('GitHub App installations loaded');
    } catch (err: any) {
      setMessage(`Error: ${err?.message || 'GitHub App request failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const testPagerDuty = async () => {
    if (!canAnalyst) {
      toast.error('Analyst role required to test PagerDuty');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.testPagerDuty();
      setMessage(`PagerDuty: ${res.status || '-'} ${res.message || ''}`);
      toast(`PagerDuty: ${res.status || '-'}`);
    } catch (err: any) {
      setMessage(`Error: ${err?.message || 'PagerDuty test failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const detailRows = (entries: [string, any][]) =>
    entries.map(([label, value]) => (
      <div key={label} className="flex items-center justify-between gap-2 text-[11px] py-0.5">
        <span className="text-dark-muted">{label}</span>
        <span className="text-dark-text truncate" title={String(value)}>{String(value ?? '-')}</span>
      </div>
    ));

  const runtimeItems: [string, any][] = [
    ['DSPM assets', ext.dspm?.assets ?? 0],
    ['Graph nodes / edges', `${ext.graph?.nodes ?? 0} / ${ext.graph?.edges ?? 0}`],
    ['Vector collections', ext.vector?.collections ?? 0],
    ['UEBA baselines', ext.ueba?.baselines ?? 0],
    ['eBPF mode', ext.ebpf?.mode || 'stopped'],
    ['Policies', `${ext.policies?.count ?? 0} (OPA: ${ext.policies?.opa_available ? 'yes' : 'no'})`],
    ['AI remediation', ext.ai_remediation?.mode || 'advisory'],
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">Platform &amp; API</h1>
          <p className="page-subtitle">GitHub App, PagerDuty, GraphQL availability, enterprise runtime state, and scan tracking.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <div className="card p-4 space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Github className="w-3.5 h-3.5 text-primary-400" /> GitHub App</h2>
            {gh.configured ? <span className="badge badge-low">configured</span> : <span className="badge badge-high">not configured</span>}
          </div>
          {detailRows([
            ['App ID', gh.app_id],
            ['Installation', gh.installation_id],
            ['Private key source', gh.private_key_source],
            ['PyJWT available', gh.jwt_available ? 'yes' : 'no'],
            ['PAT fallback', gh.pat_fallback_configured ? 'configured' : 'not configured'],
          ])}
          <button className="btn-secondary mt-1" onClick={listInstallations} disabled={!canAnalyst || busy}>List installations</button>
          <p className="text-[10px] text-dark-muted pt-1">{gh.note || 'Requires GITHUB_APP_ID and a private key.'}</p>
        </div>

        <div className="card p-4 space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Bell className="w-3.5 h-3.5 text-primary-400" /> PagerDuty</h2>
            {pd.configured ? <span className="badge badge-low">configured</span> : <span className="badge badge-high">not configured</span>}
          </div>
          {detailRows([
            ['Mode', pd.mode || 'not_configured'],
            ['Events API v2', pd.events_api ? 'enabled' : 'disabled'],
            ['REST API', pd.rest_api ? 'enabled' : 'disabled'],
          ])}
          <button className="btn-secondary mt-1" onClick={testPagerDuty} disabled={!canAnalyst || busy}>Test PagerDuty</button>
          <p className="text-[10px] text-dark-muted pt-1">{pd.note || 'Uses PAGERDUTY_ROUTING_KEY.'}</p>
        </div>

        <div className="card p-4 space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Network className="w-3.5 h-3.5 text-primary-400" /> GraphQL API</h2>
            {gql.available ? <span className="badge badge-info">available</span> : <span className="badge badge-high">not enabled</span>}
          </div>
          {detailRows([
            ['Endpoint', gql.endpoint || '/graphql'],
            ['Schema registered', gql.schema ? 'yes' : 'no'],
          ])}
          <p className="text-[10px] text-dark-muted pt-1">{gql.note || 'REST is the supported API when GraphQL is not enabled.'}</p>
          {message && <p className="text-[11px] text-dark-muted break-words pt-1">{message}</p>}
        </div>
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Server className="w-3.5 h-3.5 text-primary-400" /> Runtime state</h2>
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2">
          {runtimeItems.map(([label, value]) => (
            <div key={label} className="track-card flex-col items-start gap-0.5">
              <span className="section-label">{label}</span>
              <span className="text-dark-text text-[11px] truncate max-w-full" title={String(value)}>{String(value)}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm">Enterprise scan tracking</h2>
          <span className="text-[10px] text-dark-muted">{scans.length} scan(s)</span>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Scan</th><th>Status</th><th>Started</th><th>Completed</th><th>Summary</th></tr></thead>
            <tbody>
              {scans.length === 0 ? (
                <tr><td colSpan={5} className="text-center text-dark-muted py-5">No enterprise scans recorded yet. Run one from the Enterprise Suite.</td></tr>
              ) : scans.map((sc, i) => (
                <tr key={sc.scan_id || i}>
                  <td className="font-mono text-[10px]">{String(sc.scan_id || '-').slice(0, 20)}</td>
                  <td><span className="badge badge-info">{sc.status || 'unknown'}</span></td>
                  <td className="text-dark-muted text-[11px]">{formatDate(sc.started_at)}</td>
                  <td className="text-dark-muted text-[11px]">{formatDate(sc.completed_at)}</td>
                  <td className="text-dark-muted text-[11px]">{JSON.stringify(sc.summary || {}).slice(0, 120)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Platform;
