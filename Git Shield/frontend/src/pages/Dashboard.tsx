import { Link } from 'react-router-dom';
import {
  Activity, AlertCircle, AlertTriangle, BellRing, Bot, CheckCircle, CheckCircle2, Cpu, Database, GitBranch, Globe,
  LayoutGrid, Search, Server, Share2, Shield, XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { CardStat } from '../components/CardStat';
import { Chart } from '../components/Chart';
import { formatDate, formatRelativeTime, formatSeverity, getSeverityColor } from '../types';

function statusClass(status: string): string {
  if (status === 'implemented') return 'is-ok';
  if (status === 'partial') return 'is-partial';
  return 'is-missing';
}

export function Dashboard() {
  const { data: summary, loading, error, reload } = useApiData(() => api.getStatsSummary(), []);
  const { data: scanResp } = useApiData(() => api.getScans(), []);
  const { data: compliance } = useApiData(() => api.getFindingStats(), []);
  const { data: featuresData } = useApiData(() => api.getFeatures().catch(() => null), []);
  const { data: enterpriseStatus } = useApiData(() => api.getEnterpriseStatus().catch(() => ({})), []);
  const { data: enterpriseScans } = useApiData(() => api.getEnterpriseScans(5).catch(() => ({ items: [] })), []);
  const { data: darkWeb } = useApiData(() => api.getDarkWebAlerts().catch(() => ({ items: [] })), []);

  if (loading && !summary) {
    return <div className="text-dark-muted">Loading dashboard...</div>;
  }

  const stats = summary || {};
  const findings: any[] = stats.recent_findings || [];
  const scans: any[] = scanResp?.items || [];
  const bySeverity = stats.by_severity || compliance?.by_severity || {};

  const features: any[] = featuresData?.features || [];
  const partialCount = features.filter((f) => f.status === 'partial').length;
  const missingCount = features.filter((f) => f.status !== 'implemented' && f.status !== 'partial').length;
  const implementedCount = features.filter((f) => f.status === 'implemented').length;
  const ext = enterpriseStatus || {};
  const extScans: any[] = enterpriseScans?.items || [];

  const severityData = ['critical', 'high', 'medium', 'low', 'info'].map((name) => ({
    name: formatSeverity(name),
    count: Number(bySeverity[name] || 0),
  }));

  const categoryData = Object.entries(stats.by_category || {}).map(([name, count]) => ({
    name,
    count: Number(count),
  }));
  const topRepos = (stats.top_repos || []).map((r: any) => ({ repo: r.repo, count: Number(r.count || 0) }));

  const dwCount = darkWeb?.total ?? (darkWeb?.items || []).length;

  const tracks: { label: string; value: string; to: string; icon: any }[] = [
    { label: 'DSPM assets', value: String(ext.dspm?.assets ?? 0), to: '/dspm', icon: Database },
    { label: 'Graph nodes / edges', value: `${ext.graph?.nodes ?? 0}/${ext.graph?.edges ?? 0}`, to: '/graph', icon: Share2 },
    { label: 'Vector collections', value: `${ext.vector?.collections ?? 0} · ${ext.vector?.embedding_backend || 'hash-fallback'}`, to: '/vector', icon: Search },
    { label: 'UEBA baselines / rules', value: `${ext.ueba?.baselines ?? 0}/${ext.ueba?.rules ?? 0}`, to: '/ueba', icon: Activity },
    { label: 'eBPF mode', value: `${ext.ebpf?.mode || 'stopped'}${ext.ebpf?.available ? '' : ' · sim'}`, to: '/ebpf', icon: Cpu },
    { label: 'Policies', value: `${ext.policies?.count ?? 0} · OPA ${ext.policies?.opa_available ? 'on' : 'off'}`, to: '/policies', icon: Shield },
    { label: 'AI remediation', value: `${ext.ai_remediation?.mode || 'advisory'}${ext.ai_remediation?.execution_available ? ' · exec' : ''}`, to: '/ai-remediation', icon: Bot },
    { label: 'GitHub App', value: ext.github_app?.configured ? 'configured' : 'not configured', to: '/settings', icon: GitBranch },
    { label: 'PagerDuty', value: ext.pagerduty?.configured ? 'configured' : 'not configured', to: '/settings', icon: BellRing },
    { label: 'GraphQL', value: ext.graphql?.available ? 'available' : 'not enabled', to: '/platform', icon: Server },
  ];

  const featureIcon = (status: string) => {
    if (status === 'implemented') return <CheckCircle2 className="feature-icon" aria-hidden="true" />;
    if (status === 'partial') return <AlertTriangle className="feature-icon" aria-hidden="true" />;
    return <XCircle className="feature-icon" aria-hidden="true" />;
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <p className="page-subtitle">Live findings, severity mix, feature coverage, and tracking from the local database.</p>
        </div>
        <button className="btn-secondary !px-2.5 !py-1" onClick={reload}>
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-2 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-[11px]">{error}</div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-2">
        <CardStat label="Total Findings" value={stats.total_findings ?? 0} icon={AlertTriangle} color="#ef4444" />
        <CardStat label="Critical" value={bySeverity.critical ?? 0} icon={AlertCircle} color="#dc2626" />
        <CardStat label="High" value={bySeverity.high ?? 0} icon={AlertTriangle} color="#f97316" />
        <CardStat label="Medium" value={bySeverity.medium ?? 0} icon={Activity} color="#eab308" />
        <CardStat label="Dark Web" value={dwCount} icon={Globe} color="#38bdf8" />
        <CardStat label="Remediated" value={compliance?.remediated_findings ?? 0} icon={CheckCircle} color="#22c55e" />
      </div>

      <div className="card p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold text-dark-text text-xs flex items-center gap-1.5">
            <LayoutGrid className="w-3.5 h-3.5 text-primary-400" /> Feature Coverage &amp; Live Monitoring
          </h2>
          <div className="flex flex-wrap items-center gap-1.5 text-[9px] text-dark-muted">
            <span className="badge badge-info">total {featuresData?.total ?? features.length}</span>
            <span className="badge badge-low">implemented {implementedCount}</span>
            <span className="badge badge-medium">partial {partialCount}</span>
            <span className="badge badge-high">not implemented {missingCount}</span>
            <span>coverage {featuresData?.coverage_pct ?? 0}%</span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-1.5">
          {tracks.map((t) => (
            <Link key={t.label} to={t.to} className="track-card hover:border-primary-500/50 transition-colors">
              <t.icon className="track-icon text-primary-400" aria-hidden="true" />
              <span className="text-dark-muted truncate flex-1 min-w-0">{t.label}</span>
              <span className="text-dark-text font-medium truncate max-w-[55%]" title={t.value}>{t.value}</span>
            </Link>
          ))}
        </div>

        <div>
          <p className="section-label mb-1">Feature tracking ({features.length})</p>
          {features.length === 0 ? (
            <p className="text-[10px] text-dark-muted">Feature checklist unavailable.</p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-1">
              {features.map((f, i) => (
                <span
                  key={`${f.name}-${i}`}
                  className={`feature-chip ${statusClass(String(f.status || ''))} w-full min-w-0`}
                  title={`${f.name}\nstatus: ${f.status}\ndashboard: ${f.dashboard ? 'yes' : 'no'}\n${f.notes || ''}`}
                >
                  {featureIcon(String(f.status || ''))}
                  <span className="feature-name flex-1 min-w-0 truncate">{f.name}</span>
                  <span className="feature-state">{f.status === 'implemented' ? 'ok' : f.status === 'partial' ? 'partial' : 'gap'}</span>
                </span>
              ))}
            </div>
          )}
        </div>

        {extScans.length > 0 && (
          <details className="text-[10px] text-dark-muted">
            <summary className="cursor-pointer select-none">Recent enterprise scans ({extScans.length})</summary>
            <div className="table-container mt-1.5">
              <table className="table">
                <thead><tr><th>Scan</th><th>Status</th><th>Started</th><th>Completed</th></tr></thead>
                <tbody>
                  {extScans.map((sc, i) => (
                    <tr key={sc.scan_id || i}>
                      <td className="font-mono text-[9px]">{String(sc.scan_id || '-').slice(0, 20)}</td>
                      <td><span className="badge badge-info">{sc.status || 'unknown'}</span></td>
                      <td>{formatDate(sc.started_at)}</td>
                      <td>{formatDate(sc.completed_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-3">
          <h2 className="font-semibold text-dark-text mb-1.5 text-xs">Findings by Severity</h2>
          <Chart data={severityData} type="bar" xKey="name" yKey="count" showLegend={false} />
        </div>
        <div className="card p-3">
          <h2 className="font-semibold text-dark-text mb-1.5 text-xs">Findings by Category</h2>
          <Chart data={categoryData} type="bar" xKey="name" yKey="count" showLegend={false} />
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <div className="card p-3 xl:col-span-2">
          <div className="flex items-center justify-between mb-1.5">
            <h2 className="font-semibold text-dark-text text-xs">Recent Findings</h2>
            <Link to="/findings" className="text-xs text-primary-400 hover:underline">
              View all
            </Link>
          </div>
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Repository</th>
                  <th>Seen</th>
                </tr>
              </thead>
              <tbody>
                {findings.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="text-center text-dark-muted py-5">
                      No findings recorded yet.
                    </td>
                  </tr>
                ) : (
                  findings.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <span className="badge" style={{ color: getSeverityColor(f.severity) }}>
                          {formatSeverity(f.severity)}
                        </span>
                      </td>
                      <td>
                        <Link to={`/findings/${f.id}`} className="text-primary-400 hover:underline">
                          {f.rule_name || f.rule_id || `Finding #${f.id}`}
                        </Link>
                        <div className="text-[10px] text-dark-muted truncate max-w-xs">{f.file_path}</div>
                      </td>
                      <td className="text-dark-muted">{f.repo_full_name || f.repo || '-'}</td>
                      <td className="text-dark-muted">{formatRelativeTime(f.first_seen_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-3">
          <div className="card p-3">
            <h2 className="font-semibold text-dark-text mb-1.5 text-xs">Top Repositories</h2>
            {topRepos.length === 0 ? (
              <p className="text-[11px] text-dark-muted">No repository activity.</p>
            ) : (
              <ul className="space-y-1">
                {topRepos.slice(0, 6).map((r: any) => (
                  <li key={r.repo} className="flex items-center justify-between text-[11px]">
                    <span className="flex items-center gap-1.5 text-dark-text truncate">
                      <Database className="w-3 h-3 text-primary-400" /> {r.repo || 'Unknown'}
                    </span>
                    <span className="text-dark-muted">{r.count}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="card p-3">
            <div className="flex items-center justify-between mb-1.5">
              <h2 className="font-semibold text-dark-text text-xs">Recent Scans</h2>
              <Link to="/scans" className="text-[10px] text-primary-400 hover:underline">
                All scans
              </Link>
            </div>
            <ul className="space-y-1">
              {scans.slice(0, 5).map((s) => (
                <li key={s.id} className="flex items-center justify-between text-[11px]">
                  <Link to={`/scans/${s.id}`} className="flex items-center gap-1.5 text-primary-400 hover:underline">
                    <GitBranch className="w-3 h-3" /> #{s.id}
                  </Link>
                  <span className="text-dark-muted">
                    {s.total_findings ?? 0} findings · {s.status}
                  </span>
                </li>
              ))}
              {scans.length === 0 && <li className="text-[11px] text-dark-muted">No scans recorded.</li>}
            </ul>
          </div>
          <div className="card p-3">
            <h2 className="font-semibold text-dark-text mb-1.5 text-xs flex items-center gap-1.5">
              <Shield className="w-3 h-3 text-primary-400" /> System status
            </h2>
            <p className="text-[11px] text-dark-muted">
              Feature coverage and tracking above update from live API status. Unconfigured integrations are reported as such rather than simulated.
            </p>
            <p className="text-[9.5px] text-dark-muted mt-1.5 flex items-center gap-1">
              <Activity className="w-3 h-3" /> {ext.ueba?.rules ?? 0} UEBA rules · {ext.policies?.count ?? 0} policies · {ext.vector?.collections ?? 0} vector collections
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
