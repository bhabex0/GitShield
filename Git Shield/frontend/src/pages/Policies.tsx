import { useState } from 'react';
import { FileCode, Play, Trash2 } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

const DEFAULT_INPUT = '{"severity":"critical","environment":"prod","role":"analyst","resource":"secret","action":"read"}';

export function Policies() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const canAdmin = hasRole('admin');
  const { data, reload, error } = useApiData(() => api.getPolicies(), []);
  const [policyText, setPolicyText] = useState('Deny production access when critical secrets are exposed');
  const [ruleId, setRuleId] = useState('');
  const [severity, setSeverity] = useState('medium');
  const [evalRuleId, setEvalRuleId] = useState('');
  const [evalInput, setEvalInput] = useState(DEFAULT_INPUT);
  const [message, setMessage] = useState('');
  const [evalResult, setEvalResult] = useState('');
  const [busy, setBusy] = useState(false);

  const policies: any[] = data?.policies || [];

  const createFromText = async () => {
    if (!canAnalyst) {
      toast.error('Analyst role required to author policies');
      return;
    }
    if (!policyText.trim()) {
      toast.error('Enter policy text');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const body: Record<string, any> = { text: policyText.trim(), severity };
      if (ruleId.trim()) body.rule_id = ruleId.trim();
      const res = await api.createPolicyFromText(body);
      const p = res.policy || {};
      setMessage(`Created ${p.rule_id || 'policy'}. Rego: ${String(p.rego || '').slice(0, 200)}`);
      toast.success('Policy created from text');
      setRuleId('');
      reload();
    } catch (err: any) {
      setMessage(`Error: ${err?.message || 'Policy authoring failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const evaluate = async (rid?: string) => {
    if (!canAnalyst) {
      toast.error('Analyst role required to evaluate policies');
      return;
    }
    const target = rid || evalRuleId.trim();
    let input: Record<string, any>;
    try {
      input = JSON.parse(evalInput || '{}');
    } catch {
      toast.error('Policy input must be valid JSON');
      return;
    }
    setBusy(true);
    setEvalResult('');
    try {
      const body: { rule_id?: string; input: Record<string, any> } = { input };
      if (target) body.rule_id = target;
      const res = await api.evaluateLocalPolicies(body);
      const results: any[] = res.results || [];
      setEvalResult(
        results
          .map((r) => `${r.rule_id || r.policy_name || 'policy'}: ${r.decision || 'review'} (${r.engine || res.engine || ''}) ${JSON.stringify(r.messages || r.message || '').slice(0, 180)}`)
          .join(' | ') || JSON.stringify(res).slice(0, 500)
      );
      toast.success(`Policy evaluated (${results.length} result(s))`);
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const remove = async (rid: string) => {
    if (!canAdmin) {
      toast.error('Admin role required to delete policies');
      return;
    }
    if (!window.confirm(`Delete policy ${rid}?`)) return;
    setBusy(true);
    try {
      await api.deletePolicy(rid);
      toast.success('Policy deleted');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">Policy Authoring &amp; Rego Evaluation</h1>
          <p className="page-subtitle">Natural-language policy authoring with OPA when available, otherwise a documented local Rego subset.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      {error && <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="card p-3">
          <p className="section-label">Policies</p>
          <p className="text-lg font-semibold text-dark-text">{data?.total ?? policies.length}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Engine</p>
          <p className="text-sm font-semibold text-dark-text">{data?.engine || '-'}</p>
          <p className="text-[10px] text-dark-muted">OPA available: {data?.opa_available ? 'yes' : 'no'}</p>
        </div>
        <div className="card p-3 col-span-2">
          <p className="section-label">Note</p>
          <p className="text-[11px] text-dark-muted">{data?.note || 'OPA availability is reported honestly; unsupported policies return review.'}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><FileCode className="w-3.5 h-3.5 text-primary-400" /> Author policy from text</h2>
          <textarea
            className="input h-20 text-xs"
            value={policyText}
            onChange={(e) => setPolicyText(e.target.value)}
            placeholder="e.g. Deny production deploys when critical severity findings exist" aria-label="Rule description" />
          <div className="flex flex-wrap gap-2">
            <input className="input flex-1 min-w-[140px]" placeholder="Rule ID (optional)" value={ruleId} onChange={(e) => setRuleId(e.target.value)} aria-label="Rule ID (optional)" />
            <select className="input w-28" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
            <button className="btn-primary" onClick={createFromText} disabled={!canAnalyst || busy}>Generate policy</button>
          </div>
          {!canAnalyst && <p className="text-[10px] text-dark-muted">Analyst role required to author policies.</p>}
          {message && <p className="text-[11px] text-dark-muted break-words">{message}</p>}
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Play className="w-3.5 h-3.5 text-primary-400" /> Evaluate policy</h2>
          <input className="input" placeholder="Rule ID (blank = all)" value={evalRuleId} onChange={(e) => setEvalRuleId(e.target.value)} aria-label="Rule ID (blank = all)" />
          <textarea className="input h-20 font-mono text-[11px]" value={evalInput} onChange={(e) => setEvalInput(e.target.value)} aria-label="Policy input JSON" />
          <button className="btn-secondary" onClick={() => evaluate()} disabled={!canAnalyst || busy}>Evaluate</button>
          {evalResult && <p className="text-[11px] text-dark-muted break-words">{evalResult}</p>}
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm">Policy library</h2>
          <span className="text-[10px] text-dark-muted">{policies.length} policies</span>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Rule ID</th><th>Name</th><th>Decision</th><th>Scope</th><th>Severity</th><th>Description</th><th>Actions</th></tr></thead>
            <tbody>
              {policies.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-dark-muted py-5">No policies yet. Create one from natural language above.</td></tr>
              ) : policies.map((p) => (
                <tr key={p.rule_id}>
                  <td className="font-mono text-[10px]">{p.rule_id}</td>
                  <td>{p.name || '-'}</td>
                  <td><span className="badge badge-info">{p.decision || 'unknown'}</span></td>
                  <td>{p.scope || '-'}</td>
                  <td><span className="badge badge-medium">{p.severity || 'unknown'}</span></td>
                  <td className="text-dark-muted text-[11px]">{String(p.natural_language || p.description || '-').slice(0, 70)}</td>
                  <td>
                    <div className="flex items-center gap-1">
                      <button className="btn-secondary !px-2 !py-1" onClick={() => evaluate(p.rule_id)} disabled={!canAnalyst || busy}>Eval</button>
                      {canAdmin && (
                        <button className="btn-danger !px-2 !py-1" onClick={() => remove(p.rule_id)} disabled={busy} title={`Delete ${p.rule_id}`} aria-label={`Delete ${p.rule_id}`}>
                          <Trash2 className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Policies;
