import { useState, FormEvent } from 'react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function DAST() {
  const { hasRole } = useAuthStore();
  const canScan = hasRole('analyst');
  const { data: tools, loading } = useApiData(() => api.getDastToolsStatus(), []);
  const [targetUrl, setTargetUrl] = useState('');
  const [useCustom, setUseCustom] = useState(true);
  const [useZap, setUseZap] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);

  const toolMap = tools?.tools || {};

  const run = async (e: FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim()) return;
    setBusy(true);
    setResult(null);
    try {
      const res = await api.triggerDastScan({ target_url: targetUrl.trim(), use_zap: useZap, use_custom: useCustom });
      setResult(res);
      toast.success('DAST scan complete');
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">DAST</h1>
        <p className="text-sm text-dark-muted">
          Dynamic application scanning against an authorized target URL. OWASP ZAP is optional; when absent, only the built-in
          baseline checks run.
        </p>
      </div>

      <div className="card p-5">
        <h2 className="font-semibold text-dark-text mb-3">DAST tool availability</h2>
        {loading ? (
          <p className="text-sm text-dark-muted">Checking tools...</p>
        ) : Object.keys(toolMap).length === 0 ? (
          <p className="text-sm text-dark-muted">Tool status unavailable.</p>
        ) : (
          <div className="flex flex-wrap gap-2 text-sm">
            {Object.entries(toolMap).map(([name, available]) => (
              <span key={name} className={`px-3 py-1 rounded-full border ${available ? 'border-green-500/40 text-green-400' : 'border-red-500/40 text-red-400'}`}>
                {name}: {available ? 'available' : 'missing'}
              </span>
            ))}
          </div>
        )}
      </div>

      {canScan ? (
        <form onSubmit={run} className="card p-5 space-y-3">
          <div>
            <label className="label" htmlFor="lbl-target-url">Target URL</label>
            <input className="input" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} placeholder="https://staging.example.com" id="lbl-target-url" />
          </div>
          <div className="flex gap-4 text-sm">
            <label className="inline-flex items-center gap-2">
              <input type="checkbox" checked={useCustom} onChange={(e) => setUseCustom(e.target.checked)} /> Built-in checks
            </label>
            <label className="inline-flex items-center gap-2">
              <input type="checkbox" checked={useZap} onChange={(e) => setUseZap(e.target.checked)} disabled={!toolMap.zap} /> ZAP (if installed)
            </label>
          </div>
          <button className="btn-primary" disabled={busy || !targetUrl.trim()}>{busy ? 'Scanning...' : 'Run DAST scan'}</button>
          <p className="text-xs text-dark-muted">Only scan systems you are explicitly authorized to test.</p>
        </form>
      ) : (
        <p className="text-xs text-dark-muted">Analyst or admin access is required to run DAST scans.</p>
      )}

      {result && (
        <div className="card p-5">
          <h2 className="font-semibold text-dark-text mb-2">Scan result</h2>
          <pre className="p-3 rounded-lg bg-dark-bg border border-dark-border text-xs overflow-x-auto max-h-96">{JSON.stringify(result, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}

export default DAST;
