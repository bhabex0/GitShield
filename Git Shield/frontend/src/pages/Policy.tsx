import { useState } from 'react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function Policy() {
  const { hasRole } = useAuthStore();
  const canAdmin = hasRole('admin');
  const { data: tools } = useApiData(() => api.getSprint1ToolsStatus(), []);
  const [policyName, setPolicyName] = useState('');
  const [inputJson, setInputJson] = useState('{\n  "severity": "critical",\n  "environment": "prod"\n}');
  const [result, setResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [appName, setAppName] = useState('');

  const toolMap = tools?.tools || {};

  const evaluate = async () => {
    let input: Record<string, any> = {};
    try {
      input = JSON.parse(inputJson || '{}');
    } catch {
      toast.error('Input must be valid JSON');
      return;
    }
    setBusy(true);
    setResult(null);
    try {
      const res = await api.evaluatePolicy(policyName.trim() || null, input);
      setResult(res);
      toast.success('Policy evaluated');
    } catch {
      // handled by client (e.g. croniter missing surfaces honestly)
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">Policy & GitOps</h1>
        <p className="text-sm text-dark-muted">
          OPA/Rego policy evaluation and Argo CD sync. If the policy engine dependency or CLI is unavailable the endpoint
          returns an error instead of a fabricated verdict.
        </p>
      </div>

      <div className="card p-5">
        <h2 className="font-semibold text-dark-text mb-3">Tool availability</h2>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-sm">
          {Object.keys(toolMap).length === 0 ? (
            <p className="text-dark-muted">Tool status unavailable.</p>
          ) : (
            Object.entries(toolMap).map(([name, available]) => (
              <div key={name} className="flex items-center justify-between p-2 rounded bg-dark-bg border border-dark-border">
                <span>{name}</span>
                <span className={available ? 'text-green-400' : 'text-red-400'}>{available ? 'available' : 'missing'}</span>
              </div>
            ))
          )}
        </div>
      </div>

      {canAdmin ? (
        <>
          <div className="card p-5 space-y-3">
            <h2 className="font-semibold text-dark-text">Evaluate policy</h2>
            <div className="grid gap-2 md:grid-cols-2">
              <div>
                <label className="label" htmlFor="lbl-policy-name-optional">Policy name (optional)</label>
                <input className="input" value={policyName} onChange={(e) => setPolicyName(e.target.value)} placeholder="prod-severity-gate" id="lbl-policy-name-optional" />
              </div>
              <div>
                <label className="label" htmlFor="lbl-input">Input</label>
                <textarea className="input h-28 font-mono text-xs" value={inputJson} onChange={(e) => setInputJson(e.target.value)} id="lbl-input" />
              </div>
            </div>
            <button className="btn-primary" disabled={busy} onClick={evaluate}>{busy ? 'Evaluating...' : 'Evaluate'}</button>
            {result && (
              <pre className="p-3 rounded-lg bg-dark-bg border border-dark-border text-xs overflow-x-auto max-h-72">{JSON.stringify(result, null, 2)}</pre>
            )}
          </div>

          <div className="card p-5 space-y-3">
            <h2 className="font-semibold text-dark-text">Argo CD sync</h2>
            <div className="flex flex-wrap gap-2">
              <input className="input flex-1 min-w-[200px]" value={appName} onChange={(e) => setAppName(e.target.value)} placeholder="argocd application name" aria-label="Argo CD application" />
              <button
                className="btn-secondary"
                disabled={!appName.trim() || busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api.syncArgoCD(appName.trim());
                    setResult(res);
                    toast.success('Sync requested');
                  } catch {
                    // handled
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Sync application
              </button>
            </div>
            <p className="text-xs text-dark-muted">Requires Argo CD CLI/API configuration on the server.</p>
          </div>
        </>
      ) : (
        <p className="text-xs text-dark-muted">Admin access is required for policy evaluation and GitOps actions.</p>
      )}
    </div>
  );
}

export default Policy;
