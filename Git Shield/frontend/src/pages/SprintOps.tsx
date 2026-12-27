import { useState } from 'react';
import { Settings2 } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

const parseJson = (text: string, label: string) => {
  try {
    return JSON.parse(text);
  } catch (e: any) {
    throw new Error(`${label}: ${e?.message || 'invalid JSON'}`);
  }
};

export function SprintOps() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const canAdmin = hasRole('admin');
  const { data, loading, error, reload } = useApiData(
    () =>
      Promise.all([
        api.getCloudScans(5).catch(() => ({})),
        api.getSprint1Scans(5).catch(() => ({})),
        api.getSprint2Scans(5).catch(() => ({})),
        api.getSprint3Scans(5).catch(() => ({})),
        api.getApiVersions().catch(() => ({})),
        api.listReports().catch(() => ({})),
        canAdmin ? api.listTenants().catch(() => ({})) : Promise.resolve(null),
        api.getHAHealth().catch(() => ({})),
        api.getReplicationLag().catch(() => ({})),
        api.listBackups().catch(() => ({})),
        api.getVerificationSummary().catch(() => ({})),
        api.getSbomPlatform().catch(() => ({})),
        canAnalyst ? api.getAllowlist().catch(() => ({})) : Promise.resolve(null),
        canAnalyst ? api.getScanSchedules().catch(() => ({})) : Promise.resolve(null),
      ]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [repoPath, setRepoPath] = useState('');
  const [repoName, setRepoName] = useState('');
  const [branch, setBranch] = useState('main');
  const [baseCommit, setBaseCommit] = useState('');
  const [headCommit, setHeadCommit] = useState('');
  const [cloudProviders, setCloudProviders] = useState('aws,gcp,azure');
  const [scanOut, setScanOut] = useState<any>(null);
  const [policyName, setPolicyName] = useState('');
  const [policyInput, setPolicyInput] = useState('{"severity":"critical","environment":"prod"}');
  const [argoApp, setArgoApp] = useState('');
  const [policyOut, setPolicyOut] = useState<any>(null);
  const [reportName, setReportName] = useState('');
  const [reportCron, setReportCron] = useState('0 2 * * *');
  const [reportType, setReportType] = useState('compliance');
  const [reportFormat, setReportFormat] = useState('json');
  const [reportRecipients, setReportRecipients] = useState('');
  const [fipsData, setFipsData] = useState('sample data');
  const [fipsPlaintext, setFipsPlaintext] = useState('sample plaintext');
  const [fipsKey, setFipsKey] = useState('');
  const [fipsCipher, setFipsCipher] = useState('');
  const [fipsOut, setFipsOut] = useState<any>(null);
  const [tenantName, setTenantName] = useState('');
  const [tenantDomain, setTenantDomain] = useState('');
  const [tenantOut, setTenantOut] = useState<any>(null);
  const [enrichAlert, setEnrichAlert] = useState('{"indicator":"8.8.8.8","type":"ip"}');
  const [feedId, setFeedId] = useState('');
  const [feedName, setFeedName] = useState('');
  const [feedUrl, setFeedUrl] = useState('');
  const [enrichOut, setEnrichOut] = useState<any>(null);
  const [backupCron, setBackupCron] = useState('0 2 * * *');
  const [backupDest, setBackupDest] = useState('./backups');
  const [haOut, setHaOut] = useState<any>(null);
  const [verifyFinding, setVerifyFinding] = useState('');
  const [verifySecret, setVerifySecret] = useState('');
  const [releaseOut, setReleaseOut] = useState<any>(null);
  const [allowRule, setAllowRule] = useState('');
  const [allowPath, setAllowPath] = useState('');
  const [allowReason, setAllowReason] = useState('');
  const [schedName, setSchedName] = useState('');
  const [schedInterval, setSchedInterval] = useState('60');

  const cloudH = data?.[0] || {};
  const s1H = data?.[1] || {};
  const s2H = data?.[2] || {};
  const s3H = data?.[3] || {};
  const apiVersions = data?.[4] || {};
  const reports = data?.[5] || {};
  const tenants = data?.[6];
  const haHealth = data?.[7] || {};
  const haLag = data?.[8] || {};
  const backups = data?.[9] || {};
  const verification = data?.[10] || {};
  const sbom = data?.[11] || {};
  const allowlist = data?.[12];
  const schedules = data?.[13];

  const versionItems = apiVersions.versions || apiVersions.supported_versions || [];
  const reportItems: any[] = reports.reports || reports.items || [];
  const tenantItems: any[] = tenants?.tenants || tenants?.items || [];
  const backupItems: any[] = backups.backups || [];
  const allowItems: any[] = Array.isArray(allowlist) ? allowlist : (allowlist?.entries || allowlist?.items || []);
  const schedItems: any[] = schedules?.schedules || schedules?.items || [];

  const runner = async (fn: () => Promise<any>, ok: (r: any) => string) => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    setScanOut(null);
    try {
      const r = await fn();
      setScanOut(r);
      toast.success(ok(r));
      reload();
    } catch (e: any) {
      setScanOut({ error: e?.message || 'Request failed' });
      toast.error(e?.message || 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  const action = async (fn: () => Promise<any>, ok: string, target: (v: any) => void, needAdmin = false) => {
    if (needAdmin && !canAdmin) { toast.error('Admin role required'); return; }
    setBusy(true);
    try {
      const r = await fn();
      target(r);
      toast.success(ok);
      reload();
    } catch (e: any) {
      toast.error(e?.message || 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <div className="card p-6 text-center text-dark-muted">Loading sprint operations...</div>;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><Settings2 className="w-5 h-5 text-primary-400" /> Enterprise Sprint Scans &amp; Automation</h1>
          <p className="page-subtitle">Sprint 1-3 runners, OPA/ArgoCD, report scheduling, FIPS, multi-tenant administration, alert enrichment, HA/DR, verification, allowlist and scan schedules.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>
      {error && <div className="card p-3 text-[11px] text-yellow-400">Some sections could not be loaded: {String(error)}</div>}

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">Sprint 1-3 Scan Runners</h2>
        <p className="text-[11px] text-dark-muted">Cloud/AWS/GCP/Azure secrets, GitHub Actions, Terraform, containers, git history, SBOM/VEX, SAST and compliance scans. Repository scans run against a local filesystem path on the server.</p>
        <div className="grid grid-cols-1 md:grid-cols-3 xl:grid-cols-6 gap-2">
          <div><label className="form-label" htmlFor="lbl-repo-path">Repo path</label><input className="input" value={repoPath} onChange={(e) => setRepoPath(e.target.value)} placeholder="C:\path\to\repo" id="lbl-repo-path" /></div>
          <div><label className="form-label" htmlFor="lbl-repo-label">Repo label</label><input className="input" value={repoName} onChange={(e) => setRepoName(e.target.value)} placeholder="owner/repo" id="lbl-repo-label" /></div>
          <div><label className="form-label" htmlFor="lbl-branch">Branch</label><input className="input" value={branch} onChange={(e) => setBranch(e.target.value)} id="lbl-branch" /></div>
          <div><label className="form-label" htmlFor="lbl-base-commit">Base commit</label><input className="input" value={baseCommit} onChange={(e) => setBaseCommit(e.target.value)} placeholder="optional" id="lbl-base-commit" /></div>
          <div><label className="form-label" htmlFor="lbl-head-commit">Head commit</label><input className="input" value={headCommit} onChange={(e) => setHeadCommit(e.target.value)} placeholder="optional" id="lbl-head-commit" /></div>
          <div><label className="form-label" htmlFor="lbl-cloud-providers">Cloud providers</label><input className="input" value={cloudProviders} onChange={(e) => setCloudProviders(e.target.value)} id="lbl-cloud-providers" /></div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => runner(() => api.runCloudScan({ providers: cloudProviders.split(',').map((p) => p.trim().toLowerCase()).filter(Boolean) }), (r) => `Cloud scan: ${r.total || 0} finding(s)`)}>Run cloud secret scan</button>
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => {
            if (!repoPath) { toast.error('Enter a repo path first'); return; }
            runner(() => api.runSprint1RepoScan({ repo_path: repoPath, repo: repoName }), (r) => `Sprint 1: ${r.total || 0} finding(s)`);
          }}>Run Sprint 1 scan</button>
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => {
            if (!repoPath) { toast.error('Enter a repo path first'); return; }
            runner(() => api.runSprint2Scan({ repo_path: repoPath, repo: repoName, branch: branch || 'main', scan_history: true, scan_canaries: true, scan_fork: false }), (r) => `Sprint 2: ${r.total || 0} finding(s)`);
          }}>Run Sprint 2 scan</button>
          <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => {
            if (!repoPath) { toast.error('Enter a repo path first'); return; }
            runner(() => api.runSprint2Changes({ repo_path: repoPath, repo: repoName, branch: branch || 'main', base_commit: baseCommit, head_commit: headCommit }), (r) => `Change scan: ${r.total || 0} finding(s)`);
          }}>Sprint 2 changed files</button>
          <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => {
            if (!repoPath) { toast.error('Enter a repo path first'); return; }
            runner(() => api.runSprint3Scan({ repo_path: repoPath, repo: repoName, branch: branch || 'main', generate_sbom: true, scan_license: true, scan_vulns: true, scan_supply_chain: true, scan_sast: true, compliance_frameworks: ['gdpr', 'soc2', 'hipaa', 'pci_dss'] }), (r) => `Sprint 3: ${r.total_findings || 0} finding(s)`);
          }}>Run Sprint 3 scan</button>
        </div>
        {scanOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-56">{JSON.stringify(scanOut, null, 2)}</pre>}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          {[
            ['Cloud scans', (cloudH.items || []).length],
            ['Sprint 1 scans', (s1H.items || []).length],
            ['Sprint 2 scans', (s2H.items || []).length],
            ['Sprint 3 scans', (s3H.items || []).length],
          ].map(([label, value]) => (
            <div key={String(label)} className="track-card flex-col items-start gap-0.5">
              <span className="section-label">{label}</span><span className="text-dark-text text-sm">{String(value)}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">OPA Policy Evaluation, ArgoCD GitOps &amp; API Versions</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            <div><label className="form-label" htmlFor="lbl-policy-name-blank-all">Policy name (blank = all)</label><input className="input" value={policyName} onChange={(e) => setPolicyName(e.target.value)} placeholder="all" id="lbl-policy-name-blank-all" /></div>
            <div><label className="form-label" htmlFor="lbl-argocd-app">ArgoCD app</label><input className="input" value={argoApp} onChange={(e) => setArgoApp(e.target.value)} placeholder="app name" id="lbl-argocd-app" /></div>
          </div>
          <textarea className="input font-mono text-[10px]" rows={2} value={policyInput} onChange={(e) => setPolicyInput(e.target.value)} placeholder="policy input JSON" aria-label="Policy input JSON" />
          <div className="flex gap-2 flex-wrap">
            <button className="btn-primary" disabled={!canAnalyst || busy} onClick={async () => {
              if (!canAnalyst) { toast.error('Analyst role required'); return; }
              try { const input = parseJson(policyInput, 'Policy input'); const r = await api.evaluatePolicy(policyName || null, input); setPolicyOut(r); toast.success('Policy evaluation completed'); }
              catch (e: any) { setPolicyOut({ error: e?.message }); toast.error(e?.message || 'Policy evaluation failed'); }
            }}>Evaluate OPA/Rego</button>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => {
              if (!argoApp) { toast.error('Enter an ArgoCD application name'); return; }
              action(() => api.syncArgoCD(argoApp, true), 'ArgoCD sync requested', setPolicyOut);
            }}>ArgoCD sync</button>
            <button className="btn-secondary" onClick={async () => {
              if (!argoApp) { toast.error('Enter an ArgoCD application name'); return; }
              try { setPolicyOut(await api.getArgoCDStatus(argoApp)); } catch (e: any) { toast.error(e?.message || 'ArgoCD status failed'); }
            }}>ArgoCD status</button>
          </div>
          {policyOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-40">{JSON.stringify(policyOut, null, 2)}</pre>}
          <div className="section-label">API versions</div>
          <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-28">{JSON.stringify(versionItems.length ? versionItems : apiVersions, null, 2).slice(0, 1500)}</pre>
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Automated Report Scheduling</h2>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
            <div><label className="form-label" htmlFor="lbl-report-name">Report name</label><input className="input" value={reportName} onChange={(e) => setReportName(e.target.value)} placeholder="Weekly SOC2" id="lbl-report-name" /></div>
            <div><label className="form-label" htmlFor="lbl-cron-expression">Cron expression</label><input className="input" value={reportCron} onChange={(e) => setReportCron(e.target.value)} id="lbl-cron-expression" /></div>
            <div><label className="form-label" htmlFor="lbl-report-type">Report type</label><select className="input" value={reportType} onChange={(e) => setReportType(e.target.value)} id="lbl-report-type"><option>compliance</option><option>findings</option><option>executive</option><option>sla</option></select></div>
            <div><label className="form-label" htmlFor="lbl-format">Format</label><select className="input" value={reportFormat} onChange={(e) => setReportFormat(e.target.value)} id="lbl-format"><option>json</option><option>csv</option><option>pdf</option></select></div>
            <div className="col-span-2"><label className="form-label" htmlFor="lbl-recipients-comma-separated">Recipients (comma separated)</label><input className="input" value={reportRecipients} onChange={(e) => setReportRecipients(e.target.value)} placeholder="soc@example.com" id="lbl-recipients-comma-separated" /></div>
          </div>
          <button className="btn-primary" disabled={!canAdmin || busy} onClick={() => action(() => api.scheduleReport({ name: reportName || 'Scheduled report', cron_expression: reportCron || '0 2 * * *', report_type: reportType, format: reportFormat, recipients: reportRecipients.split(',').map((s) => s.trim()).filter(Boolean), enabled: true }), 'Report scheduled', setReleaseOut, true)}>Schedule report</button>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Report</th><th>Name</th><th>Schedule</th><th>Type</th><th>Enabled</th><th>Next run</th><th>Actions</th></tr></thead>
              <tbody>
                {reportItems.length === 0 ? <tr><td colSpan={7} className="text-center text-dark-muted py-3">No scheduled reports</td></tr> : reportItems.map((r: any) => (
                  <tr key={r.report_id || r.id}>
                    <td className="font-mono text-[10px]">{r.report_id || r.id || '-'}</td>
                    <td>{r.name || '-'}</td>
                    <td className="font-mono text-[10px]">{r.cron_expression || r.schedule || '-'}</td>
                    <td>{r.report_type || '-'}</td>
                    <td>{r.enabled === false ? 'no' : 'yes'}</td>
                    <td className="text-[11px] text-dark-muted">{r.next_run ? formatDate(r.next_run) : '-'}</td>
                    <td>{canAdmin ? <button className="btn-danger" disabled={busy} onClick={() => action(() => api.deleteReport(String(r.report_id || r.id)), 'Report deleted', setReleaseOut, true)}>Delete</button> : '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">FIPS 140-2 Mode &amp; Multi-tenant Administration</h2>
          <p className="text-[11px] text-dark-muted">FIPS activation requires a validated FIPS provider on the host. When unavailable the API reports this honestly. Tenant routes require admin.</p>
          <div className="grid grid-cols-2 gap-2">
            <div><label className="form-label" htmlFor="lbl-data-to-hash">Data to hash</label><input className="input" value={fipsData} onChange={(e) => setFipsData(e.target.value)} id="lbl-data-to-hash" /></div>
            <div><label className="form-label" htmlFor="lbl-plaintext-to-encrypt">Plaintext to encrypt</label><input className="input" value={fipsPlaintext} onChange={(e) => setFipsPlaintext(e.target.value)} id="lbl-plaintext-to-encrypt" /></div>
            <div><label className="form-label" htmlFor="lbl-key-optional-base64">Key (optional base64)</label><input className="input" value={fipsKey} onChange={(e) => setFipsKey(e.target.value)} id="lbl-key-optional-base64" /></div>
            <div><label className="form-label" htmlFor="lbl-ciphertext-json-decrypt">Ciphertext JSON (decrypt)</label><input className="input" value={fipsCipher} onChange={(e) => setFipsCipher(e.target.value)} id="lbl-ciphertext-json-decrypt" /></div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-secondary" disabled={!canAdmin || busy} onClick={() => action(() => api.enableFIPS(), 'FIPS enable attempted', setFipsOut, true)}>Attempt FIPS enable</button>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => api.fipsHash(fipsData || 'sample data'), 'FIPS hash computed', setFipsOut)}>FIPS hash</button>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(async () => { const r = await api.fipsEncrypt(fipsPlaintext || 'sample plaintext', fipsKey || undefined); setFipsCipher(JSON.stringify({ ciphertext: r.ciphertext, key: r.key, nonce: r.nonce, tag: r.tag })); return r; }, 'FIPS encrypt completed', setFipsOut)}>FIPS encrypt</button>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => { let payload: any; try { payload = parseJson(fipsCipher, 'Ciphertext'); } catch { payload = { ciphertext: fipsCipher, key: fipsKey }; } return api.fipsDecrypt(payload); }, 'FIPS decrypt completed', setFipsOut)}>FIPS decrypt</button>
          </div>
          {fipsOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(fipsOut, null, 2)}</pre>}
          <div className="section-label">Tenants</div>
          {canAdmin ? (
            <>
              <div className="grid grid-cols-2 gap-2">
                <input className="input" value={tenantName} onChange={(e) => setTenantName(e.target.value)} placeholder="Tenant name" aria-label="Tenant name" />
                <input className="input" value={tenantDomain} onChange={(e) => setTenantDomain(e.target.value)} placeholder="acme.example" aria-label="Tenant domain" />
              </div>
              <button className="btn-primary" disabled={busy} onClick={() => action(() => api.createTenant({ name: tenantName || 'Tenant', domain: tenantDomain }), 'Tenant created', setTenantOut, true)}>Create tenant</button>
              <div className="table-container border-0 rounded-none">
                <table className="table">
                  <thead><tr><th>Tenant ID</th><th>Name</th><th>Domain</th><th>Status</th><th>API keys</th><th>Actions</th></tr></thead>
                  <tbody>
                    {tenantItems.length === 0 ? <tr><td colSpan={6} className="text-center text-dark-muted py-3">No tenants</td></tr> : tenantItems.map((t: any) => (
                      <tr key={t.tenant_id}>
                        <td className="font-mono text-[10px]">{t.tenant_id}</td><td>{t.name}</td><td>{t.domain || '-'}</td><td>{t.status || '-'}</td><td>{(t.api_keys || []).length}</td>
                        <td><button className="btn-secondary" disabled={busy} onClick={() => action(() => api.createTenantApiKey(String(t.tenant_id)), 'API key generated', setTenantOut, true)}>New API key</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : <p className="text-[11px] text-dark-muted">Admin role required to list/create tenants and manage API keys.</p>}
          {tenantOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(tenantOut, null, 2)}</pre>}
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Alert Enrichment &amp; Threat Intelligence Feeds</h2>
          <textarea className="input font-mono text-[10px]" rows={2} value={enrichAlert} onChange={(e) => setEnrichAlert(e.target.value)} aria-label="Alert JSON to enrich" />
          <div className="grid grid-cols-3 gap-2">
            <input className="input" value={feedId} onChange={(e) => setFeedId(e.target.value)} placeholder="feed id" aria-label="Feed ID" />
            <input className="input" value={feedName} onChange={(e) => setFeedName(e.target.value)} placeholder="feed name" aria-label="Feed name" />
            <input className="input" value={feedUrl} onChange={(e) => setFeedUrl(e.target.value)} placeholder="feed URL" aria-label="Feed URL" />
          </div>
          <div className="flex gap-2 flex-wrap">
            <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.enrichAlert(parseJson(enrichAlert, 'Alert JSON')), 'Alert enrichment completed', setEnrichOut)}>Enrich alert (VirusTotal / AbuseIPDB)</button>
            <button className="btn-secondary" disabled={!canAdmin || busy} onClick={() => action(() => api.addThreatFeed({ feed_id: feedId || `feed-${Date.now()}`, name: feedName || 'Threat feed', url: feedUrl, format: 'json', interval_hours: 24 }), 'Threat feed added', setEnrichOut, true)}>Add threat feed</button>
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => api.updateThreatFeeds(), 'Threat feed update completed', setEnrichOut)}>Update threat feeds</button>
          </div>
          {enrichOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-40">{JSON.stringify(enrichOut, null, 2)}</pre>}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">HA / DR Health, Replication &amp; Backups</h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Overall healthy</span><span className="text-dark-text text-[11px]">{haHealth.overall_healthy === true ? 'yes' : haHealth.overall_healthy === false ? 'no' : (haHealth.status || '-')}</span></div>
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Node role</span><span className="text-dark-text text-[11px]">{haHealth.role || haHealth.node_role || '-'}</span></div>
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Backups</span><span className="text-dark-text text-[11px]">{backupItems.length}</span></div>
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Replication lag</span><span className="text-dark-text text-[11px] truncate max-w-full">{String(haLag.replication_lag?.max_lag_seconds ?? JSON.stringify(haLag.replication_lag || {}).slice(0, 40) ?? '-')}</span></div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div><label className="form-label" htmlFor="lbl-backup-schedule-cron">Backup schedule cron</label><input className="input" value={backupCron} onChange={(e) => setBackupCron(e.target.value)} id="lbl-backup-schedule-cron" /></div>
            <div><label className="form-label" htmlFor="lbl-backup-destination">Backup destination</label><input className="input" value={backupDest} onChange={(e) => setBackupDest(e.target.value)} id="lbl-backup-destination" /></div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => api.triggerBackup({ name: 'Manual backup', source_paths: ['./data'], destination: backupDest || './backups' }), 'Backup completed', setHaOut)}>Run backup now</button>
            <button className="btn-secondary" disabled={!canAdmin || busy} onClick={() => action(() => api.scheduleBackup({ name: 'Scheduled backup', schedule: backupCron || '0 2 * * *', destination: backupDest || './backups', source_paths: ['./data'] }), 'Backup scheduled', setHaOut, true)}>Schedule backup</button>
            <button className="btn-secondary" disabled={!canAdmin || busy} onClick={() => action(() => api.triggerReplicationSync(), 'Replication sync triggered', setHaOut, true)}>Trigger replication sync</button>
          </div>
          {haOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(haOut, null, 2)}</pre>}
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Backup ID</th><th>Name</th><th>Status</th><th>Created</th><th>Destination</th></tr></thead>
              <tbody>
                {backupItems.length === 0 ? <tr><td colSpan={5} className="text-center text-dark-muted py-3">No backups recorded</td></tr> : backupItems.map((b: any, i: number) => (
                  <tr key={b.backup_id || b.job_id || b.id || i}>
                    <td className="font-mono text-[10px]">{b.backup_id || b.job_id || b.id || '-'}</td><td>{b.name || '-'}</td><td>{b.status || '-'}</td>
                    <td className="text-[11px] text-dark-muted">{formatDate(b.created_at || b.started_at)}</td><td>{b.destination || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Verification, SBOM, Allowlist, Scan Schedules &amp; SARIF</h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Verifiable findings</span><span className="text-dark-text text-[11px]">{verification.verifiable ?? verification.total_verifiable ?? verification.summary?.total ?? 0}</span></div>
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Verified live</span><span className="text-dark-text text-[11px]">{verification.verified_live ?? verification.live ?? 0}</span></div>
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">SBOM repositories</span><span className="text-dark-text text-[11px]">{(sbom.repositories && sbom.repositories.length) || sbom.total || 0}</span></div>
            <div className="track-card flex-col items-start gap-0.5"><span className="section-label">Allowlist entries</span><span className="text-dark-text text-[11px]">{allowlist ? allowItems.length : '-'}</span></div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <input className="input" value={verifyFinding} onChange={(e) => setVerifyFinding(e.target.value)} placeholder="Finding ID to verify" aria-label="Finding ID to verify" />
            <input className="input" value={verifySecret} onChange={(e) => setVerifySecret(e.target.value)} placeholder="Raw secret (optional)" aria-label="Raw secret to verify" />
          </div>
          <div className="flex gap-2 flex-wrap">
            <button className="btn-secondary" disabled={!canAnalyst || busy} onClick={() => action(() => { const payload: any = {}; if (verifyFinding) payload.finding_id = Number(verifyFinding); if (verifySecret) payload.raw_secret = verifySecret; return api.verifyCredentials(payload); }, 'Credential verification completed', setReleaseOut)}>Verify credential</button>
            <button className="btn-secondary" onClick={async () => { try { await api.exportSarif(); toast.success('SARIF downloaded'); } catch (e: any) { toast.error(e?.message || 'SARIF export failed'); } }}>Export SARIF</button>
          </div>
          {releaseOut && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-36">{JSON.stringify(releaseOut, null, 2)}</pre>}
          {allowlist ? (
            <>
              <div className="section-label">False-positive allowlist</div>
              <div className="grid grid-cols-3 gap-2">
                <input className="input" value={allowRule} onChange={(e) => setAllowRule(e.target.value)} placeholder="rule id" aria-label="Rule ID" />
                <input className="input" value={allowPath} onChange={(e) => setAllowPath(e.target.value)} placeholder="file path contains" aria-label="File path contains" />
                <input className="input" value={allowReason} onChange={(e) => setAllowReason(e.target.value)} placeholder="reason" aria-label="Reason" />
              </div>
              <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.addAllowlistEntry({ rule_id: allowRule, file_path_contains: allowPath || undefined, reason: allowReason || undefined }), 'Allowlist entry added', setReleaseOut)}>Add allowlist entry</button>
              <div className="table-container border-0 rounded-none">
                <table className="table">
                  <thead><tr><th>#</th><th>Rule ID</th><th>File path contains</th><th>Reason</th><th>Expires</th><th>Actions</th></tr></thead>
                  <tbody>
                    {allowItems.length === 0 ? <tr><td colSpan={6} className="text-center text-dark-muted py-3">No allowlist entries</td></tr> : allowItems.map((a: any, i: number) => (
                      <tr key={i}>
                        <td>{i}</td><td>{typeof a === 'string' ? a : (a.rule_id || '-')}</td><td>{typeof a === 'object' ? (a.file_path_contains || '-') : '-'}</td>
                        <td>{typeof a === 'object' ? (a.reason || '-') : '-'}</td><td className="text-[11px] text-dark-muted">{typeof a === 'object' && a.expires_at ? formatDate(a.expires_at) : '-'}</td>
                        <td><button className="btn-danger" disabled={!canAnalyst || busy} onClick={() => action(() => api.deleteAllowlistEntry(i), 'Allowlist entry removed', setReleaseOut)}>Remove</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : <p className="text-[11px] text-dark-muted">Allowlist management requires analyst or admin role.</p>}
          <div className="section-label">Scan schedules</div>
          {schedules ? (
            <>
              <div className="grid grid-cols-2 gap-2">
                <input className="input" value={schedName} onChange={(e) => setSchedName(e.target.value)} placeholder="schedule name" aria-label="Schedule name" />
                <input className="input" type="number" value={schedInterval} onChange={(e) => setSchedInterval(e.target.value)} aria-label="Schedule interval in minutes" />
              </div>
              <button className="btn-primary" disabled={!canAnalyst || busy} onClick={() => action(() => api.createScanSchedule({ name: schedName || 'Scheduled scan', interval_minutes: Number(schedInterval || 60), enabled: true }), 'Scan schedule added', setReleaseOut)}>Add schedule</button>
              <div className="table-container border-0 rounded-none">
                <table className="table">
                  <thead><tr><th>Schedule ID</th><th>Name</th><th>Interval (min)</th><th>Enabled</th><th>Actions</th></tr></thead>
                  <tbody>
                    {schedItems.length === 0 ? <tr><td colSpan={5} className="text-center text-dark-muted py-3">No scan schedules</td></tr> : schedItems.map((s: any) => (
                      <tr key={s.schedule_id || s.id}>
                        <td className="font-mono text-[10px]">{s.schedule_id || s.id || '-'}</td><td>{s.name || '-'}</td><td>{s.interval_minutes || s.interval || '-'}</td><td>{s.enabled === false ? 'no' : 'yes'}</td>
                        <td><button className="btn-danger" disabled={!canAnalyst || busy} onClick={() => action(() => api.deleteScanSchedule(String(s.schedule_id || s.id)), 'Scan schedule deleted', setReleaseOut)}>Delete</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : <p className="text-[11px] text-dark-muted">Scan schedule management requires analyst or admin role.</p>}
        </div>
      </div>
    </div>
  );
}

export default SprintOps;
