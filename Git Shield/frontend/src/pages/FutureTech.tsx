import { useState } from 'react';
import { Lightbulb } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

const SHADOW_SAMPLE = JSON.stringify([
  { name: 'prod-db-copy', type: 'postgres', environment: 'test', managed: false, encrypted: false, public: true, contains_pii: true, owner: '' },
  { name: 'clean-store', type: 's3', environment: 'prod', managed: true, encrypted: true, public: false, owner: 'data-team' },
], null, 2);

const THEFT_SAMPLE = JSON.stringify([
  { actor: 'scraper-bot', endpoint: '/v1/chat', prompt: 'extract example 1', tokens: 3500, model: 'gpt-x' },
  { actor: 'scraper-bot', endpoint: '/v1/chat', prompt: 'extract example 2', tokens: 3500, model: 'gpt-y' },
], null, 2);

const INSIDER_SAMPLE = JSON.stringify([
  { user: 'alice', privileged: true, sensitive_assets: 5, downloads: 10, exports: 4, egress_alerts: 2, after_hours_events: 4, ueba_anomalies: 2, offboarded: true },
  { user: 'bob', access_level: 'viewer', sensitive_assets: 0 },
], null, 2);

const FILES_SAMPLE = JSON.stringify([
  { path: 'src/tls.py', content: 'RSA 1024 legacy TLSv1 MD5' },
  { path: 'k8s/deploy.yaml', content: 'runtimeClassName: kata-tee\nattestation_verify: true' },
]);

const MESH_SAMPLE = JSON.stringify({
  domains: [{ name: 'finance', owner: 'cfo', products: [{ name: 'payments', owner: 'fin-team', classification: 'pci', schema: { fields: [] } }] }],
  access_grants: [{ principal: 'ext-user', product: 'payments', role: 'admin', external: true, purpose: '' }],
}, null, 2);

const DIFF_SAMPLE = `diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,4 @@
 import os
+password = "supersecret123"
+subprocess.run(cmd, shell=True)
+verify = False`;

const MULTI_SAMPLE = JSON.stringify({
  nodes: [
    { id: 'aws:s3:raw', type: 'S3Bucket', properties: { classification: 'pii', encrypted: true } },
    { id: 'gcp:bigquery:analytics', type: 'GCPBucket', properties: { classification: 'pii', public: true } },
  ],
  edges: [{ source: 'aws:s3:raw', target: 'gcp:bigquery:analytics', type: 'FLOWS_TO' }],
}, null, 2);

const parseJson = (text: string, label: string) => {
  try {
    return JSON.parse(text);
  } catch (e: any) {
    throw new Error(`${label}: ${e?.message || 'invalid JSON'}`);
  }
};

function FindingsRows({ items, titleKey, detailKey }: { items: any[]; titleKey: string; detailKey?: string }) {
  if (!items || items.length === 0) return <p className="text-[11px] text-dark-muted">No findings recorded yet.</p>;
  return (
    <div className="table-container border-0 rounded-none">
      <table className="table">
        <thead><tr><th>Severity</th><th>{titleKey}</th><th>Details</th></tr></thead>
        <tbody>
          {items.slice(0, 25).map((f, i) => {
            const raw = f[detailKey || 'detail'] ?? f.reasons ?? f.indicators ?? f.kinds ?? f.remediation ?? f.message ?? '';
            const detail = Array.isArray(raw) ? raw.join('; ') : typeof raw === 'object' && raw !== null ? JSON.stringify(raw) : String(raw || '-');
            return (
              <tr key={f.finding_id || f.rule_id || i}>
                <td><span className={`badge badge-${String(f.severity || f.status || 'info').toLowerCase()}`}>{String(f.severity || f.status || '-')}</span></td>
                <td>{String(f[titleKey] ?? f.actor ?? f.user ?? f.name ?? f.asset ?? f.path ?? f.subject ?? f.rule_id ?? '-')}</td>
                <td className="text-[11px] text-dark-muted">{detail}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function FutureTech() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const canAdmin = hasRole('admin');
  const { data, loading, error, reload } = useApiData(
    () =>
      Promise.all([
        api.getFutureTechStatus().catch(() => ({})),
        api.getShadowData().catch(() => ({})),
        api.getModelTheft().catch(() => ({})),
        api.getInsiderRisk().catch(() => ({})),
        api.getEgressAlerts(15).catch(() => ({})),
        api.getAbacPolicies().catch(() => ({})),
        api.getQuantumReadiness().catch(() => ({})),
        api.getConfidentialComputing().catch(() => ({})),
        api.getDataMesh().catch(() => ({})),
        api.getCodeReview().catch(() => ({})),
        api.getSecretsLifecycle().catch(() => ({})),
        api.mapMulticloudFlow().catch(() => ({})),
      ]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [shadowText, setShadowText] = useState(SHADOW_SAMPLE);
  const [theftText, setTheftText] = useState(THEFT_SAMPLE);
  const [insiderText, setInsiderText] = useState(INSIDER_SAMPLE);
  const [egressChannel, setEgressChannel] = useState('personal_email');
  const [egressDest, setEgressDest] = useState('attacker@gmail.com');
  const [egressContent, setEgressContent] = useState('AKIAIOSFODNN7EXAMPLE SSN 123-45-6789 contact test@example.com');
  const [egressOut, setEgressOut] = useState<any>(null);
  const [abacSubject, setAbacSubject] = useState('{"id":"u1","role":"analyst","department":"security"}');
  const [abacResource, setAbacResource] = useState('{"id":"repo:demo","classification":"internal","owner":"u2"}');
  const [abacContext, setAbacContext] = useState('{"mfa":true,"device_trusted":true}');
  const [abacAction, setAbacAction] = useState('read');
  const [abacOut, setAbacOut] = useState<any>(null);
  const [cryptoFiles, setCryptoFiles] = useState(FILES_SAMPLE);
  const [meshText, setMeshText] = useState(MESH_SAMPLE);
  const [diffText, setDiffText] = useState(DIFF_SAMPLE);
  const [rotCred, setRotCred] = useState('');
  const [secretsOut, setSecretsOut] = useState<any>(null);
  const [multiText, setMultiText] = useState(MULTI_SAMPLE);
  const [multiOut, setMultiOut] = useState<any>(null);

  const st = data?.[0] || {};
  const shadow = data?.[1] || {};
  const theft = data?.[2] || {};
  const insider = data?.[3] || {};
  const egress = data?.[4] || {};
  const abac = data?.[5] || {};
  const quantum = data?.[6] || {};
  const confidential = data?.[7] || {};
  const mesh = data?.[8] || {};
  const review = data?.[9] || {};
  const secrets = data?.[10] || {};
  const multicloud = data?.[11] || {};
  const policies: any[] = abac.policies || [];

  const run = async (fn: () => Promise<any>, ok: (res: any) => string) => {
    if (!canAnalyst) {
      toast.error('Analyst role required for this action');
      return;
    }
    setBusy(true);
    try {
      const res = await fn();
      toast.success(ok(res));
      reload();
    } catch (e: any) {
      toast.error(e?.message || 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) {
    return <div className="card p-6 text-center text-dark-muted">Loading future-tech security assessments...</div>;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><Lightbulb className="w-5 h-5 text-primary-400" /> Future-Tech Security</h1>
          <p className="page-subtitle">Shadow data, model theft, insider risk, egress DLP, zero-trust ABAC, quantum readiness, confidential computing, data mesh, code review, secrets lifecycle and multi-cloud flows. Heuristic/assessment modules are labelled honestly.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>
      {error && <div className="card p-3 text-[11px] text-yellow-400">Some sections could not be loaded: {String(error)}</div>}

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border"><h2 className="font-semibold text-dark-text text-sm">Capability status</h2></div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Capability</th><th>Status</th><th>Mode</th></tr></thead>
            <tbody>
              {(st.capabilities || []).map((c: any) => (
                <tr key={c.name}>
                  <td>{c.name}</td>
                  <td><span className={`badge ${c.status === 'implemented' ? 'badge-low' : 'badge-medium'}`}>{c.status}</span></td>
                  <td className="text-[11px] text-dark-muted">{c.mode}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {(st.notes || []).length > 0 && <p className="px-4 py-2 text-[10px] text-dark-muted">{st.notes.join(' ')}</p>}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Shadow Data Detection</h2>
          <p className="text-[11px] text-dark-muted">Unmanaged stores, forgotten backups and prod-like data in test/dev/backup environments. Risk score: {String(shadow.risk_score ?? '-')} — {String(shadow.total ?? 0)} finding(s).</p>
          <textarea className="input font-mono text-[10px]" rows={4} value={shadowText} onChange={(e) => setShadowText(e.target.value)} aria-label="Shadow IT discovery payload" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const records = parseJson(shadowText, 'Shadow records'); if (!Array.isArray(records)) throw new Error('records must be a JSON array'); return api.runShadowDataScan(records); }, (r) => `Shadow data: ${r.total || 0} finding(s), risk ${r.risk_score || 0}`)}>Scan shadow data</button>
          <FindingsRows items={shadow.findings || []} titleKey="asset" detailKey="reasons" />
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Model Theft / Extraction Detection</h2>
          <p className="text-[11px] text-dark-muted">API/LLM access log heuristics. Flagged actors: {String(theft.flagged ?? 0)} of {String(theft.analyzed_events ?? 0)} event(s).</p>
          <textarea className="input font-mono text-[10px]" rows={4} value={theftText} onChange={(e) => setTheftText(e.target.value)} aria-label="Model theft log entries" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const events = parseJson(theftText, 'Model theft events'); if (!Array.isArray(events)) throw new Error('events must be a JSON array'); return api.analyzeModelTheft(events); }, (r) => `Flagged ${r.flagged || 0} actor(s)`)}>Analyze access logs</button>
          <FindingsRows items={theft.actors || []} titleKey="actor" detailKey="indicators" />
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Insider Risk Scoring</h2>
          <p className="text-[11px] text-dark-muted">Weighted factor model across access, behaviour, egress, privilege and HR lifecycle signals. High risk: {String(insider.high_risk ?? 0)} of {String(insider.subjects_scored ?? 0)} subject(s).</p>
          <textarea className="input font-mono text-[10px]" rows={4} value={insiderText} onChange={(e) => setInsiderText(e.target.value)} aria-label="Insider threat findings" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const subjects = parseJson(insiderText, 'Insider subjects'); if (!Array.isArray(subjects)) throw new Error('subjects must be a JSON array'); return api.scoreInsiderRisk(subjects); }, (r) => `Scored ${r.subjects_scored || 0} subject(s)`)}>Score insider risk</button>
          <FindingsRows items={(insider.results || []).map((r: any) => ({ severity: r.severity, actor: r.user, indicators: `Score ${r.risk_score} — ${(r.recommendations || []).join('; ')}` }))} titleKey="actor" detailKey="indicators" />
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Data Egress / DLP Monitoring</h2>
          <p className="text-[11px] text-dark-muted">Classifies outbound payloads for secrets/PII/PHI/PCI with channel/destination risk. Recorded egress alerts: {String(egress.total ?? 0)}.</p>
          <div className="grid grid-cols-2 gap-2">
            <input className="input" value={egressChannel} onChange={(e) => setEgressChannel(e.target.value)} placeholder="channel" aria-label="Channel" />
            <input className="input" value={egressDest} onChange={(e) => setEgressDest(e.target.value)} placeholder="destination" aria-label="Destination" />
          </div>
          <textarea className="input font-mono text-[10px]" rows={3} value={egressContent} onChange={(e) => setEgressContent(e.target.value)} aria-label="Egress channel content" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const r = await api.scanEgress({ channel: egressChannel, destination: egressDest, content: egressContent, actor: 'react-ui' }); setEgressOut(r); return r; }, (r) => `Egress verdict: ${r.verdict} (risk ${r.risk_score})`)}>Scan egress payload</button>
          {egressOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(egressOut, null, 2)}</pre>}
          <FindingsRows items={(egress.items || []).map((a: any) => ({ severity: a.verdict, actor: a.channel, indicators: `risk ${a.risk_score} → ${a.destination || 'unknown'} (${(a.categories || []).join(', ')})`, created_at: formatDate(a.created_at) }))} titleKey="actor" detailKey="indicators" />
        </div>

        <div className="card p-4 space-y-2 xl:col-span-2">
          <h2 className="font-semibold text-dark-text text-sm">Zero-Trust ABAC Evaluation</h2>
          <p className="text-[11px] text-dark-muted">Deny-overrides attribute-based access evaluation. Default zero-trust policy is built in; custom policies require admin role.</p>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Policy</th><th>Default</th><th>Rules</th><th>Actions</th></tr></thead>
              <tbody>
                {policies.length === 0 ? (
                  <tr><td colSpan={4} className="text-center text-dark-muted py-3">No policies available</td></tr>
                ) : policies.map((p: any) => (
                  <tr key={p.policy_id}>
                    <td>{p.name || p.policy_id}<div className="text-[10px] text-dark-muted">{p.policy_id}</div></td>
                    <td>{p.default_effect || 'deny'}</td>
                    <td>{(p.rules || []).length}</td>
                    <td>
                      {p.policy_id !== 'zero-trust-default' && canAdmin ? (
                        <button className="btn-danger" disabled={busy} onClick={async () => {
                          setBusy(true);
                          try { await api.deleteAbacPolicy(p.policy_id); toast.success('ABAC policy deleted'); reload(); }
                          catch (e: any) { toast.error(e?.message || 'Delete failed'); }
                          finally { setBusy(false); }
                        }}>Delete</button>
                      ) : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
            <textarea className="input font-mono text-[10px]" rows={2} value={abacSubject} onChange={(e) => setAbacSubject(e.target.value)} placeholder="subject JSON" aria-label="Subject JSON" />
            <textarea className="input font-mono text-[10px]" rows={2} value={abacResource} onChange={(e) => setAbacResource(e.target.value)} placeholder="resource JSON" aria-label="Resource JSON" />
            <textarea className="input font-mono text-[10px]" rows={2} value={abacContext} onChange={(e) => setAbacContext(e.target.value)} placeholder="context JSON" aria-label="Context JSON" />
            <input className="input" value={abacAction} onChange={(e) => setAbacAction(e.target.value)} placeholder="action" aria-label="Action" />
          </div>
          <div className="flex gap-2 flex-wrap">
            <button className="btn-secondary" onClick={async () => {
              try {
                const res = await api.evaluateAbac({ subject: parseJson(abacSubject, 'Subject'), resource: parseJson(abacResource, 'Resource'), context: parseJson(abacContext, 'Context'), action: abacAction || 'read' });
                setAbacOut(res);
                toast(res.decision === 'allow' ? 'Access allowed' : 'Access denied');
              } catch (e: any) { toast.error(e?.message || 'Evaluation failed'); }
            }}>Evaluate access request</button>
            {canAdmin && (
              <button className="btn-primary" disabled={busy} onClick={async () => {
                if (!window.confirm('Add a custom sample zero-trust policy?')) return;
                setBusy(true);
                try {
                  await api.addAbacPolicy({
                    name: `Custom policy ${new Date().toLocaleTimeString()}`,
                    description: 'Admin-authored policy',
                    default_effect: 'deny',
                    continuous_verification: true,
                    rules: [
                      { rule_id: 'allow-viewer-low', effect: 'allow', subjects: { roles: ['viewer', 'analyst', 'admin'] }, actions: ['read'], resources: { patterns: ['public/*'], classification: ['public'] }, conditions: { mfa: true, device_trusted: true } },
                      { rule_id: 'deny-untrusted', effect: 'deny', subjects: { roles: ['*'] }, actions: ['*'], resources: { patterns: ['*'] }, conditions: { device_trusted: false } },
                    ],
                  });
                  toast.success('ABAC policy created');
                  reload();
                } catch (e: any) { toast.error(e?.message || 'Add policy failed'); }
                finally { setBusy(false); }
              }}>Add custom policy</button>
            )}
          </div>
          {abacOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-40">{JSON.stringify(abacOut, null, 2)}</pre>}
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Quantum-Ready Crypto &amp; Confidential Computing</h2>
          <p className="text-[11px] text-dark-muted">Static readiness assessment only — post-quantum algorithms are not applied. Quantum readiness: {String(quantum.readiness || 'not-scanned')} (score {String(quantum.readiness_score ?? '-')}). Confidential computing status: {String(confidential.status || 'not-assessed')}.</p>
          <textarea className="input font-mono text-[10px]" rows={4} value={cryptoFiles} onChange={(e) => setCryptoFiles(e.target.value)} aria-label="Cryptography asset inventory" />
          <div className="flex gap-2 flex-wrap">
            <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const files = parseJson(cryptoFiles, 'Crypto files'); if (!Array.isArray(files)) throw new Error('files must be a JSON array'); return api.scanQuantumReadiness(files); }, (r) => `Quantum readiness: ${r.readiness} (${r.total} finding(s))`)}>Scan quantum readiness</button>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const files = parseJson(cryptoFiles, 'Crypto files'); if (!Array.isArray(files)) throw new Error('files must be a JSON array'); return api.assessConfidentialComputing(files); }, (r) => `Confidential computing: ${r.status}`)}>Assess confidential computing</button>
          </div>
          <div className="section-label">Quantum findings</div>
          <FindingsRows items={quantum.findings || []} titleKey="path" detailKey="impact" />
          <div className="section-label">Confidential computing gaps</div>
          {(confidential.gaps || []).length === 0 ? <p className="text-[11px] text-dark-muted">No assessment data yet.</p> : (
            <ul className="list-disc pl-4 text-[11px] text-dark-muted space-y-0.5">{confidential.gaps.map((g: string, i: number) => <li key={i}>{g}</li>)}</ul>
          )}
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Data Mesh Governance Validation</h2>
          <p className="text-[11px] text-dark-muted">Validates domain ownership, product metadata, classification and least-privilege access grants. Governance score: {String(mesh.governance_score ?? '-')}.</p>
          <textarea className="input font-mono text-[10px]" rows={4} value={meshText} onChange={(e) => setMeshText(e.target.value)} aria-label="Service mesh configuration" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const config = parseJson(meshText, 'Data mesh'); return api.validateDataMesh(config); }, (r) => `Data mesh: ${r.total || 0} finding(s), score ${r.governance_score || 0}`)}>Validate data mesh</button>
          <FindingsRows items={mesh.findings || []} titleKey="subject" detailKey="detail" />
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Security Code Review</h2>
          <p className="text-[11px] text-dark-muted">Rule-based security review of a unified diff — no external LLM is called; comments are advisory. Latest verdict: {String(review.verdict || 'not-run')}.</p>
          <textarea className="input font-mono text-[10px]" rows={6} value={diffText} onChange={(e) => setDiffText(e.target.value)} aria-label="Configuration diff" />
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(() => api.reviewCodeDiff({ diff: diffText }), (r) => `Code review: ${r.verdict} (${r.total_comments || 0} comment(s))`)}>Review diff</button>
          <FindingsRows items={review.comments || []} titleKey="path" detailKey="title" />
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Secrets Lifecycle Automation</h2>
          <p className="text-[11px] text-dark-muted">Rotation planning from rotation records. Live vault/provider execution is only available when configured; otherwise honest manual tasks are returned. Overdue: {String(secrets.overdue ?? 0)}, due soon: {String(secrets.due_soon ?? 0)}.</p>
          <div className="flex gap-2 flex-wrap items-end">
            <div className="flex-1 min-w-[180px]">
              <label className="form-label" htmlFor="lbl-credential-id-to-request-rotation">Credential ID (to request rotation)</label>
              <input className="input" value={rotCred} onChange={(e) => setRotCred(e.target.value)} placeholder="credential id" id="lbl-credential-id-to-request-rotation" />
            </div>
          </div>
          <div className="flex gap-2 flex-wrap">
            <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => run(async () => { const r = await api.planSecretsLifecycle(); setSecretsOut(r); return r; }, (r) => `Rotation plan: ${r.overdue || 0} overdue, ${r.due_soon || 0} due soon`)}>Generate rotation plan (from ledger)</button>
            <button className="btn-secondary" disabled={!canAdmin || busy} onClick={async () => {
              if (!canAdmin) { toast.error('Admin role required'); return; }
              if (!rotCred) { toast.error('Enter a credential id first'); return; }
              setBusy(true);
              try {
                const r = await api.rotateSecret(rotCred);
                setSecretsOut(r);
                toast(r.executed ? 'Rotation executed' : `Rotation not executed: ${r.status || 'manual_required'}`);
              } catch (e: any) { toast.error(e?.message || 'Rotation request failed'); }
              finally { setBusy(false); }
            }}>Request automated rotation</button>
          </div>
          {secretsOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(secretsOut, null, 2)}</pre>}
          <FindingsRows items={(secrets.tasks || []).map((t: any) => ({ severity: t.priority === 'overdue' ? 'high' : (t.priority === 'due-soon' ? 'medium' : 'low'), actor: t.name || t.credential_id, indicators: `due ${t.due_at || '-'} — ${t.execution} (${t.action})` }))} titleKey="actor" detailKey="indicators" />
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Multi-Cloud Data Flow Mapping</h2>
          <p className="text-[11px] text-dark-muted">Provider inference across the local security graph or supplied nodes/edges. Cross-provider flows: {String(multicloud.cross_provider_flows ?? 0)}, risk flows: {String(multicloud.risk_flows ?? 0)}. Providers: {JSON.stringify(multicloud.providers || {})}.</p>
          <textarea className="input font-mono text-[10px]" rows={4} value={multiText} onChange={(e) => setMultiText(e.target.value)} aria-label="Input payload" />
          <div className="flex gap-2 flex-wrap">
            <button className="btn-primary" disabled={busy} onClick={async () => {
              setBusy(true);
              try { const payload = parseJson(multiText, 'Flow payload'); const r = await api.mapMulticloudFlows(payload.nodes || [], payload.edges || [], payload.classification || {}); setMultiOut(r); toast.success(`Risk flows: ${r.risk_flows || 0}`); }
              catch (e: any) { toast.error(e?.message || 'Flow mapping failed'); }
              finally { setBusy(false); }
            }}>Map supplied flows</button>
            <button className="btn-secondary" onClick={reload}>Refresh local graph flow</button>
          </div>
          {multiOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify({ cross_provider_flows: multiOut.cross_provider_flows, risk_flows: multiOut.risk_flows, providers: multiOut.providers }, null, 2)}</pre>}
          <FindingsRows items={multicloud.risks || []} titleKey="source_name" detailKey="reasons" />
        </div>
      </div>
    </div>
  );
}

export default FutureTech;
