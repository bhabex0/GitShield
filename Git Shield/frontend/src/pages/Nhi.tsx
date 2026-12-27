import { useState } from 'react';
import { KeyRound, ShieldCheck } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Nhi() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getNhiSummary().catch(() => ({})),
        api.getNhiInventory().catch(() => ({ items: [] })),
        api.getNhiGovernanceReport().catch(() => ({})),
        api.getEvidenceSummary().catch(() => ({})),
        api.getEvidenceLedger(50).catch(() => ({ items: [] })),
        api.verifyEvidenceLedger().catch(() => ({})),
        api.getSbomPlatform().catch(() => ({})),
      ]),
    []
  );
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState<any>(null);
  const summary = data?.[0] || {};
  const inventory: any[] = data?.[1]?.items || [];
  const governance = data?.[2] || {};
  const evidence = data?.[3] || {};
  const ledger: any[] = data?.[4]?.items || [];
  const verification = data?.[5] || {};
  const sbom = data?.[6] || {};

  const anchor = async () => {
    if (!canAnalyst) { toast.error('Analyst role required'); return; }
    setBusy(true);
    try { const r = await api.anchorEvidenceLedger(); setOut(r); toast.success('Evidence ledger anchored'); reload(); }
    catch (e: any) { toast.error(e?.message || 'Anchor failed'); }
    finally { setBusy(false); }
  };

  const provenance = async (findingId: string) => {
    if (!findingId) { toast.error('Enter a finding ID'); return; }
    try { setOut(await api.getEvidenceProvenance(findingId)); }
    catch (e: any) { toast.error(e?.message || 'Provenance lookup failed'); }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title flex items-center gap-2"><KeyRound className="w-5 h-5 text-primary-400" /> NHI Governance, Evidence &amp; SBOM</h1>
          <p className="page-subtitle">Non-human identity governance, CycloneDX SBOM coverage, tamper-evident evidence ledger with verification and anchoring.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
        {[
          ['NHI total', summary.total ?? summary.total_nhis ?? inventory.length],
          ['Privileged', summary.privileged ?? summary.high_risk ?? '-'],
          ['Dormant', summary.dormant ?? summary.unused ?? '-'],
          ['Ledger entries', evidence.total_entries ?? evidence.ledger_entries ?? ledger.length],
          ['SBOM repos', (sbom.repositories && sbom.repositories.length) || sbom.total || '-'],
        ].map(([label, value]) => (
          <div key={String(label)} className="track-card flex-col items-start gap-0.5">
            <span className="section-label">{label}</span><span className="text-dark-text text-[11px]">{String(value)}</span>
          </div>
        ))}
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">NHI Inventory ({inventory.length})</h2>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Identity</th><th>Type</th><th>Owner</th><th>Provider</th><th>Risk</th><th>Last used</th></tr></thead>
            <tbody>
              {inventory.length === 0 ? <tr><td colSpan={6} className="text-center text-dark-muted py-3">No non-human identities discovered</td></tr> : inventory.slice(0, 50).map((n: any, i: number) => (
                <tr key={n.id || n.nhi_id || i}>
                  <td className="font-mono text-[10px]">{n.name || n.identity || n.key_id || '-'}</td>
                  <td>{n.type || n.credential_type || '-'}</td><td>{n.owner || '-'}</td><td>{n.provider || '-'}</td>
                  <td><span className={`badge badge-${String(n.risk_level || n.severity || 'low').toLowerCase()}`}>{n.risk_level || n.severity || '-'}</span></td>
                  <td className="text-[11px] text-dark-muted">{formatDate(n.last_used_at || n.last_used)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {Object.keys(governance || {}).length > 0 && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-32">{JSON.stringify(governance, null, 2).slice(0, 1200)}</pre>}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><ShieldCheck className="w-3.5 h-3.5 text-primary-400" /> Evidence Ledger ({ledger.length})</h2>
            <div className="flex gap-2 flex-wrap">
              <button className="btn-secondary" onClick={async () => { try { setOut(await api.verifyEvidenceLedger()); toast.success('Ledger verification completed'); } catch (e: any) { toast.error(e?.message); } }}>Verify ledger</button>
              <button className="btn-secondary" onClick={async () => { try { await api.exportEvidenceLedger(); toast.success('Ledger exported'); } catch (e: any) { toast.error(e?.message); } }}>Export ledger JSON</button>
              <button className="btn-primary" disabled={!canAnalyst || busy} onClick={anchor}>Anchor ledger</button>
            </div>
          </div>
          <p className="text-[11px] text-dark-muted">Latest verification: {JSON.stringify(verification).slice(0, 220)}</p>
          <div className="flex gap-2">
            <input className="input flex-1" id="nhiProvFinding" placeholder="Finding ID for provenance lookup" aria-label="Finding ID for provenance lookup" />
            <button className="btn-secondary" onClick={() => provenance((document.getElementById('nhiProvFinding') as HTMLInputElement | null)?.value || '')}>Provenance</button>
          </div>
          {out && <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-40">{JSON.stringify(out, null, 2).slice(0, 2000)}</pre>}
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Seq</th><th>Event</th><th>Entity</th><th>Hash</th><th>Time</th></tr></thead>
              <tbody>
                {ledger.length === 0 ? <tr><td colSpan={5} className="text-center text-dark-muted py-3">No ledger entries</td></tr> : ledger.slice(0, 20).map((e: any, i: number) => (
                  <tr key={i}><td className="font-mono text-[10px]">{e.seq ?? e.sequence ?? i}</td><td>{e.event_type || e.action || '-'}</td><td className="text-[11px]">{e.entity_id || e.entity || '-'}</td>
                    <td className="font-mono text-[10px] text-dark-muted">{String(e.hash || e.entry_hash || e.sha256 || '-').slice(0, 16)}</td><td className="text-[11px] text-dark-muted">{formatDate(e.created_at || e.timestamp || e.event_time)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">SBOM Platform</h2>
          {(sbom.repositories || []).length === 0 ? <p className="text-[11px] text-dark-muted">No SBOMs generated yet. Run a Sprint 3 scan from Sprint Scans &amp; Automation.</p> : (
            <div className="table-container border-0 rounded-none">
              <table className="table">
                <thead><tr><th>Repository</th><th>Format</th><th>Components</th><th>Generated</th></tr></thead>
                <tbody>
                  {(sbom.repositories || []).map((r: any, i: number) => (
                    <tr key={i}><td>{r.repository || r.repo_full_name || r.name || '-'}</td><td>{r.format || r.spec_version || '-'}</td><td>{r.component_count ?? r.components ?? '-'}</td><td className="text-[11px] text-dark-muted">{formatDate(r.generated_at || r.created_at)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <pre className="text-[10px] bg-dark-bg/60 rounded p-2 overflow-auto max-h-48">{JSON.stringify({ evidence_summary: evidence, sbom_summary: sbom.summary || {} }, null, 2).slice(0, 1500)}</pre>
        </div>
      </div>
    </div>
  );
}

export default Nhi;
