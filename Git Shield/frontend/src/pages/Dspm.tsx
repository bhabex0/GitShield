import { useState } from 'react';
import { Database, Play } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function Dspm() {
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const { data: summary, reload } = useApiData(() => api.getDspmSummary(), []);
  const { data: assetsData, reload: reloadAssets } = useApiData(() => api.getDspmAssets(), []);
  const [content, setContent] = useState('');
  const [filePath, setFilePath] = useState('app/.env');
  const [repoName, setRepoName] = useState('manual');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const items: any[] = assetsData?.items || [];
  const sum = summary || {};

  const refresh = () => {
    reload();
    reloadAssets();
  };

  const scan = async () => {
    if (!content.trim()) {
      toast.error('Paste content to classify first');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.scanDspmContent({
        content,
        file_path: filePath.trim() || 'inline',
        repo_name: repoName.trim() || 'manual',
      });
      setMessage(res.sensitive ? `Classified ${res.asset?.sensitivity} / ${res.asset?.data_type}` : res.message || 'No sensitive data matched');
      toast.success(res.sensitive ? 'Sensitive asset classified' : 'No sensitive pattern matched');
      refresh();
    } catch {
      // handled by client
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="page-title">DSPM Discovery</h1>
          <p className="page-subtitle">Classify sensitive data assets with compliance tags from supplied content.</p>
        </div>
        <button className="btn-secondary" onClick={refresh}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          ['Assets', sum.total_assets ?? 0],
          ['Average exposure', sum.average_exposure_score ?? 0],
          ['Sensitivities', Object.entries(sum.by_sensitivity || {}).map(([k, v]) => `${k}:${v}`).join(' ') || '-'],
          ['Compliance coverage', Object.entries(sum.compliance_coverage || {}).map(([k, v]: [string, any]) => `${k}:${v?.covered ?? 0}`).join(' ') || '-'],
        ].map(([label, value]) => (
          <div key={String(label)} className="card p-3">
            <p className="text-[10px] uppercase tracking-wider text-dark-muted">{String(label)}</p>
            <p className="text-base font-semibold text-dark-text truncate" title={String(value)}>{String(value)}</p>
          </div>
        ))}
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm flex items-center gap-2"><Database className="w-4 h-4 text-primary-400" /> Scan content</h2>
        <div className="grid gap-2 md:grid-cols-2">
          <div>
            <label className="label" htmlFor="lbl-file-path">File path</label>
            <input className="input" value={filePath} onChange={(e) => setFilePath(e.target.value)} id="lbl-file-path" />
          </div>
          <div>
            <label className="label" htmlFor="lbl-repository-source">Repository / source</label>
            <input className="input" value={repoName} onChange={(e) => setRepoName(e.target.value)} id="lbl-repository-source" />
          </div>
        </div>
        <textarea
          className="input h-24 font-mono text-xs"
          placeholder="Paste content to classify (e.g. AWS key, customer PII, credentials)"
          value={content}
          onChange={(e) => setContent(e.target.value)} aria-label="Paste content to classify (e.g. AWS key, customer PII, credentials)" />
        <div className="flex items-center gap-2">
          <button className="btn-primary" onClick={scan} disabled={!canWrite || busy}>
            <Play className="w-3.5 h-3.5" /> {busy ? 'Scanning...' : 'Scan content'}
          </button>
          {!canWrite && <span className="text-[10px] text-dark-muted">Analyst role required to run scans.</span>}
          {message && <span className="text-[11px] text-dark-muted">{message}</span>}
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-2.5 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm">Discovered data assets</h2>
          <span className="text-[10px] text-dark-muted">{items.length} asset(s)</span>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead>
              <tr>
                <th>Sensitivity</th><th>Data type</th><th>Asset type</th><th>File</th><th>Repository</th><th>Exposure</th><th>Compliance</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-dark-muted py-6">No sensitive assets discovered yet.</td></tr>
              ) : items.map((a) => (
                <tr key={a.asset_id || `${a.file_path}-${a.first_seen}`}>
                  <td><span className="badge badge-info">{a.sensitivity || 'unknown'}</span></td>
                  <td>{a.data_type || '-'}</td>
                  <td>{a.asset_type || '-'}</td>
                  <td className="text-dark-muted">{a.file_path || a.asset_id || '-'}</td>
                  <td className="text-dark-muted">{a.repo_name || '-'}</td>
                  <td>{a.exposure_score ?? 0}</td>
                  <td className="text-dark-muted">{(a.compliance_tags || []).join(', ') || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Dspm;
