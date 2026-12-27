import { useState } from 'react';
import { Activity, Eye, FileText, Smartphone } from 'lucide-react';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatDate } from '../types';

export function AuditObservability() {
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getAudit(200).catch(() => ({ items: [] })),
        api.getMetrics().catch(() => ({})),
        api.getCoverageReport().catch(() => ({})),
        api.getFeatures().catch(() => ({ features: [] })),
        api.getMobileStatus().catch(() => ({})),
        api.getExtensionStatus().catch(() => ({})),
        api.getDevopsStatus().catch(() => ({})),
        api.getMCPManifest().catch(() => ({ tools: [] })),
        api.getHealthDetailed().catch(() => ({})),
        api.getVersion().catch(() => ({})),
        api.getWorkspaceStatus().catch(() => ({})),
      ]),
    []
  );
  const [tab, setTab] = useState<'audit' | 'observability' | 'coverage' | 'clients' | 'features'>('audit');
  const audit: any[] = data?.[0]?.items || [];
  const metrics = data?.[1] || {};
  const coverage = data?.[2] || {};
  const features = data?.[3] || {};
  const mobile = data?.[4] || {};
  const extension = data?.[5] || {};
  const devops = data?.[6] || {};
  const mcp = data?.[7] || {};
  const health = data?.[8] || {};
  const version = data?.[9] || {};
  const workspace = data?.[10] || {};
  const featureList: any[] = features.features || [];

  const tabs: [typeof tab, string][] = [
    ['audit', 'Audit Log'],
    ['observability', 'Observability & AI Agents'],
    ['coverage', 'Coverage & Blind Spots'],
    ['clients', 'Mobile, Extension & DevOps'],
    ['features', 'Feature Cross-Check'],
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><Eye className="w-5 h-5 text-primary-400" /> Audit, Observability, Coverage &amp; Clients</h1>
          <p className="page-subtitle">Audit trail, metrics/health, MCP AI tool manifest, coverage limitations, mobile/extension status, CI/CD &amp; SOC control plane, and PDF feature cross-check.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="flex gap-1 flex-wrap border-b border-dark-border pb-1">
        {tabs.map(([key, label]) => (
          <button key={key} className={`tab ${tab === key ? 'active' : ''} px-3 py-1.5 text-xs rounded-t`} onClick={() => setTab(key)}>{label}</button>
        ))}
      </div>

      {tab === 'audit' && (
        <div className="card overflow-hidden">
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Entity</th><th>Details</th></tr></thead>
              <tbody>
                {audit.length === 0 ? <tr><td colSpan={5} className="text-center text-dark-muted py-4">No audit events</td></tr> : audit.slice(0, 100).map((a: any, i: number) => (
                  <tr key={a.id || i}>
                    <td className="text-[11px] text-dark-muted">{formatDate(a.event_time || a.created_at || a.timestamp)}</td>
                    <td>{a.actor || a.username || '-'}</td><td>{a.event_type || a.action || '-'}</td>
                    <td>{a.entity_type || '-'} / {a.entity_id || '-'}</td>
                    <td className="text-[11px] text-dark-muted">{String(a.details_json || a.details || '').slice(0, 120)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'observability' && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            {[
              ['Findings', metrics.counts?.findings ?? '-'],
              ['Users', metrics.counts?.users ?? metrics.counts?.monitored_users ?? '-'],
              ['Scans', metrics.counts?.scans ?? '-'],
              ['Health', health.status || health.overall || '-'],
              ['Version', version.version || version.app_version || '-'],
              ['Uptime', health.uptime || health.uptime_seconds || '-'],
              ['Database', health.database?.status || health.database || '-'],
              ['MCP tools', (mcp.tools || []).length],
            ].map(([label, value]) => (
              <div key={String(label)} className="track-card flex-col items-start gap-0.5">
                <span className="section-label">{label}</span><span className="text-dark-text text-[11px] truncate max-w-full" title={String(value)}>{String(value)}</span>
              </div>
            ))}
          </div>
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
            <div className="card p-4 space-y-2">
              <h2 className="font-semibold text-dark-text text-sm">Health (detailed)</h2>
              <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(health, null, 2).slice(0, 2000)}</pre>
            </div>
            <div className="card p-4 space-y-2">
              <h2 className="font-semibold text-dark-text text-sm">Metrics</h2>
              <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(metrics, null, 2).slice(0, 2000)}</pre>
            </div>
            <div className="card p-4 space-y-2">
              <h2 className="font-semibold text-dark-text text-sm">MCP / AI Agent Tools</h2>
              <div className="table-container border-0 rounded-none">
                <table className="table">
                  <thead><tr><th>Tool</th><th>Description</th></tr></thead>
                  <tbody>
                    {(mcp.tools || []).length === 0 ? <tr><td colSpan={2} className="text-center text-dark-muted py-3">No MCP tools listed</td></tr> : (mcp.tools || []).map((t: any, i: number) => (
                      <tr key={t.name || i}><td className="font-mono text-[10px]">{t.name || '-'}</td><td className="text-[11px] text-dark-muted">{String(t.description || '').slice(0, 100)}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'coverage' && (
        <div className="card p-4 space-y-3">
          <h2 className="font-semibold text-dark-text text-sm">Coverage &amp; Blind Spots</h2>
          {Object.keys(coverage || {}).length === 0 ? <p className="text-[11px] text-dark-muted">No coverage data available.</p> : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {Object.entries(coverage).map(([key, value]) => (
                  <div key={key} className="track-card flex-col items-start gap-1">
                    <span className="section-label">{key.replace(/_/g, ' ')}</span>
                    <div className="text-[11px] text-dark-muted break-words max-h-40 overflow-auto">
                      {typeof value === 'object' ? JSON.stringify(value, null, 2).slice(0, 800) : String(value)}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'clients' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Smartphone className="w-3.5 h-3.5 text-primary-400" /> Mobile App</h2>
            <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(mobile, null, 2).slice(0, 1800)}</pre>
          </div>
          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm">Browser Extension</h2>
            <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(extension, null, 2).slice(0, 1800)}</pre>
          </div>
          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Activity className="w-3.5 h-3.5 text-primary-400" /> CI/CD, API &amp; SOC</h2>
            <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(devops, null, 2).slice(0, 1800)}</pre>
          </div>
          <div className="card p-4 space-y-2 xl:col-span-3">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><FileText className="w-3.5 h-3.5 text-primary-400" /> Workspace Status</h2>
            <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-40">{JSON.stringify(workspace, null, 2).slice(0, 2000)}</pre>
          </div>
        </div>
      )}

      {tab === 'features' && (
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Feature Cross-Check — {features.implemented ?? 0}/{features.total ?? featureList.length} implemented ({features.coverage_pct ?? '-'}%)</h2>
          {features.source_pdf && <p className="text-[10px] text-dark-muted">Source: {features.source_pdf}</p>}
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Feature</th><th>Status</th><th>Dashboard</th><th>Evidence</th><th>Notes</th></tr></thead>
              <tbody>
                {featureList.length === 0 ? <tr><td colSpan={5} className="text-center text-dark-muted py-4">No feature data</td></tr> : featureList.map((f: any, i: number) => (
                  <tr key={f.name || i}>
                    <td>{f.name}</td>
                    <td><span className={`badge ${f.status === 'implemented' ? 'badge-low' : f.status === 'partial' ? 'badge-medium' : 'badge-high'}`}>{f.status || '-'}</span></td>
                    <td>{f.dashboard ? 'yes' : 'no'}</td>
                    <td className="text-[10px] text-dark-muted">{(f.evidence || []).join(', ').slice(0, 120)}</td>
                    <td className="text-[11px] text-dark-muted">{String(f.notes || '').slice(0, 160)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export default AuditObservability;
