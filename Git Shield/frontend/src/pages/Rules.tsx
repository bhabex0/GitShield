import { useState } from 'react';
import { FlaskConical, ShieldBan } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function Rules() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, reload } = useApiData(
    () => Promise.all([api.getDetectionRules().catch(() => ({ items: [] }))]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [rule, setRule] = useState({ id: '', name: '', category: 'custom', severity: 'high', pattern: '' });
  const [testContent, setTestContent] = useState('password = "supersecret123"');
  const [testOut, setTestOut] = useState<any>(null);
  const [pushFile, setPushFile] = useState('src/config.py');
  const [pushContent, setPushContent] = useState('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"');
  const [pushOut, setPushOut] = useState<any>(null);
  const rulesData = data?.[0] || {};
  const items: any[] = rulesData.items || [];

  const action = async (fn: () => Promise<any>, ok: string, setter: (v: any) => void) => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try { const r = await fn(); setter(r); toast.success(ok); reload(); }
    catch (e: any) { toast.error(e?.message || 'Request failed'); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><FlaskConical className="w-5 h-5 text-primary-400" /> Detection Rules &amp; Push Protection</h1>
          <p className="page-subtitle">Custom regex detection rules with content testers, plus pre-publish push protection scanning with allowlist awareness.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Detection Rules ({items.length}, custom: {rulesData.custom_rules_count ?? '-'})</h2>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
            <input className="input" value={rule.id} onChange={(e) => setRule({ ...rule, id: e.target.value })} placeholder="rule id" aria-label="Rule ID" />
            <input className="input" value={rule.name} onChange={(e) => setRule({ ...rule, name: e.target.value })} placeholder="name" aria-label="Name" />
            <input className="input" value={rule.category} onChange={(e) => setRule({ ...rule, category: e.target.value })} placeholder="category" aria-label="Category" />
            <select className="input" value={rule.severity} onChange={(e) => setRule({ ...rule, severity: e.target.value })} aria-label="Rule severity"><option>low</option><option>medium</option><option>high</option><option>critical</option></select>
            <input className="input md:col-span-2" value={rule.pattern} onChange={(e) => setRule({ ...rule, pattern: e.target.value })} placeholder="regex pattern" aria-label="Regular expression pattern" />
          </div>
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.createDetectionRule(rule), 'Detection rule created', setTestOut)}>Create rule</button>
          <textarea className="input font-mono text-[10px]" rows={3} value={testContent} onChange={(e) => setTestContent(e.target.value)} aria-label="Test content" />
          <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => api.testDetectionRules(testContent), 'Rule test completed', setTestOut)}>Test content against all rules</button>
          {testOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-40">{JSON.stringify(testOut, null, 2).slice(0, 1800)}</pre>}
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>ID</th><th>Name</th><th>Category</th><th>Severity</th><th>Custom</th></tr></thead>
              <tbody>
                {items.length === 0 ? <tr><td colSpan={5} className="text-center text-dark-muted py-3">No detection rules available</td></tr> : items.slice(0, 60).map((r: any, i: number) => (
                  <tr key={r.id || i}><td className="font-mono text-[10px]">{r.id || '-'}</td><td>{r.name || '-'}</td><td>{r.category || '-'}</td>
                    <td><span className={`badge badge-${String(r.severity || 'medium').toLowerCase()}`}>{r.severity || '-'}</span></td><td>{r.custom === true || r.is_custom ? 'yes' : 'no'}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><ShieldBan className="w-3.5 h-3.5 text-primary-400" /> Push Protection</h2>
          <p className="text-[11px] text-dark-muted">Scans content before publish and blocks pushes containing critical/high secrets (allowlist-aware).</p>
          <div><label className="form-label" htmlFor="lbl-file-path">File path</label><input className="input" value={pushFile} onChange={(e) => setPushFile(e.target.value)} id="lbl-file-path" /></div>
          <textarea className="input font-mono text-[10px]" rows={6} value={pushContent} onChange={(e) => setPushContent(e.target.value)} aria-label="Push protection test content" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.runPushProtectionScan(pushFile, pushContent), 'Push protection scan completed', setPushOut)}>Scan before push</button>
          {pushOut && (
            <>
              <div className={`badge ${pushOut.blocked ? 'badge-critical' : 'badge-low'}`}>{pushOut.blocked ? 'BLOCKED' : 'ALLOWED'}</div>
              <p className="text-[11px] text-dark-muted">{pushOut.message}</p>
              <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(pushOut.findings || [], null, 2).slice(0, 2200)}</pre>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export default Rules;
