import { useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatDate } from '../types';

const FRAMEWORKS = [
  'gdpr', 'soc2', 'iso27001', 'pci_dss', 'hipaa', 'nist_csf', 'nist_800_53',
  'nist_800_171', 'fedramp', 'cmmc', 'cis',
];

export function Compliance() {
  const [framework, setFramework] = useState('gdpr');
  const { data, loading, error, reload } = useApiData(
    () => api.generateComplianceReport({ framework }),
    [framework]
  );
  const { data: frameworkData } = useApiData(() => api.getComplianceFrameworks().catch(() => null), []);
  const [busy, setBusy] = useState(false);
  const frameworkMap: Record<string, any> = {};
  for (const item of frameworkData?.frameworks || []) frameworkMap[item.framework] = item;

  const summary = data?.summary || {};
  const requirements = data?.requirements || {};
  const recommendations: string[] = data?.recommendations || [];
  const criticalDetail: any[] = data?.critical_findings_detail || [];

  const exportPkg = async () => {
    setBusy(true);
    try {
      await api.exportEvidencePackage();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="page-title">Compliance</h1>
          <p className="page-subtitle">
            Reports generated from real findings in the local database across {FRAMEWORKS.length} frameworks. Control mapping is indicative, not a certification.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <select className="input w-auto" value={framework} onChange={(e) => setFramework(e.target.value)} aria-label="Compliance framework">
            {FRAMEWORKS.map((f) => (
              <option key={f} value={f}>
                {f.toUpperCase()}{frameworkMap[f]?.controls ? ` (${frameworkMap[f].controls} controls)` : ''}
              </option>
            ))}
          </select>
          <button className="btn-secondary" onClick={reload}>Refresh</button>
          <button className="btn-primary" onClick={exportPkg} disabled={busy}>
            <Download className="w-3.5 h-3.5" /> Evidence package
          </button>
        </div>
      </div>
      {frameworkData?.note && <p className="text-[10px] text-dark-muted">{frameworkData.note}</p>}

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {loading && !data ? (
        <div className="text-dark-muted">Generating report...</div>
      ) : data ? (
        <>
          <div className="card p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-dark-text">{data.framework?.toUpperCase()} report</h2>
                <p className="text-xs text-dark-muted">
                  Generated {formatDate(data.generated_at)} by {data.generated_by || 'system'}
                </p>
              </div>
              <span className="badge text-base">
                {data.compliance_status || summary.compliance_status || 'review'}
              </span>
            </div>
            {data.note && <p className="mt-3 text-xs text-dark-muted">{data.note}</p>}
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {[
              ['Total findings', summary.total_findings ?? 0],
              ['Critical', summary.critical_findings ?? 0],
              ['High', summary.high_findings ?? 0],
              ['Remediated', summary.remediated_findings ?? 0],
            ].map(([label, value]) => (
              <div key={String(label)} className="card p-3">
                <p className="text-xl font-bold text-dark-text">{String(value)}</p>
                <p className="text-[11px] text-dark-muted">{label}</p>
              </div>
            ))}
          </div>

          {criticalDetail.length > 0 && (
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3">Critical findings detail</h2>
              <div className="table-container">
                <table className="table">
                  <thead>
                    <tr><th>ID</th><th>Rule</th><th>Repo</th><th>File</th><th>Status</th></tr>
                  </thead>
                  <tbody>
                    {criticalDetail.map((c) => (
                      <tr key={c.id}>
                        <td>{c.id}</td>
                        <td>{c.rule_name || c.rule_id}</td>
                        <td className="text-dark-muted">{c.repo_full_name || '-'}</td>
                        <td className="text-dark-muted text-xs">{c.file_path}</td>
                        <td className="capitalize">{String(c.status || '').replace(/_/g, ' ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {Object.keys(requirements).length > 0 && (
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3">Requirements</h2>
              <div className="space-y-2">
                {Object.entries(requirements).map(([key, val]: [string, any]) => (
                  <div key={key} className="flex items-center justify-between p-3 rounded-lg bg-dark-bg border border-dark-border text-sm">
                    <span className="text-dark-text">{val?.title || key}</span>
                    <span className="text-dark-muted">
                      {val?.status || '-'} · {val?.findings_count ?? val?.findings?.length ?? 0} finding(s)
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {recommendations.length > 0 && (
            <div className="card p-5">
              <h2 className="font-semibold text-dark-text mb-3 flex items-center gap-2"><FileText className="w-4 h-4" /> Recommendations</h2>
              <ul className="list-disc pl-5 space-y-1 text-sm text-dark-muted">
                {recommendations.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}

export default Compliance;
