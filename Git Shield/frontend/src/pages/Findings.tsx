import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { RefreshCw, Search } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate, formatSeverity, getSeverityColor } from '../types';

const STATUSES = ['new', 'triaged', 'notified', 'remediated', 'false_positive', 'reopened', 'accepted_risk'];

export function Findings() {
  const navigate = useNavigate();
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkStatus, setBulkStatus] = useState('triaged');
  const [page, setPage] = useState(1);
  const [busy, setBusy] = useState(false);

  const { data, loading, error, reload } = useApiData(
    () => api.getFindings({ page, per_page: 25, search: search || undefined, severity: severity || undefined, status: status || undefined }),
    [page, search, severity, status]
  );

  const findings = useMemo(() => data?.items || data?.findings || [], [data]);
  const totalPages = data?.total_pages || 1;
  const total = data?.total || findings.length;

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };

  const selectAll = () => {
    if (selected.size === findings.length) setSelected(new Set());
    else setSelected(new Set(findings.map((f: any) => String(f.id))));
  };

  const applyBulk = async () => {
    if (!canWrite || selected.size === 0) return;
    setBusy(true);
    try {
      await api.bulkUpdateFindings(Array.from(selected).map(Number), bulkStatus);
      toast.success(`Updated ${selected.size} finding(s)`);
      setSelected(new Set());
      reload();
    } catch {
      // client already surfaced the error toast
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-dark-text">Findings</h1>
          <p className="text-sm text-dark-muted">{total} finding(s) matching current filters.</p>
        </div>
        <button className="btn-secondary" onClick={() => api.exportFindingsCsv()}>
          Export CSV
        </button>
      </div>

      <div className="card p-4 flex flex-wrap gap-3 items-end">
        <div className="flex-1 min-w-[220px]">
          <label className="label">Search</label>
          <div className="relative">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-dark-muted" />
            <input
              className="input pl-9"
              placeholder="Rule, file path, repository..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }} aria-label="Rule, file path, repository" />
          </div>
        </div>
        <div>
          <label className="label" htmlFor="lbl-severity">Severity</label>
          <select className="input" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} id="lbl-severity">
            <option value="">All</option>
            {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
              <option key={s} value={s}>
                {formatSeverity(s)}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="lbl-status">Status</label>
          <select className="input" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} id="lbl-status">
            <option value="">All</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <button className="btn-secondary" onClick={reload} aria-label="Refresh">
          <RefreshCw className="w-4 h-4" />
        </button>
      </div>

      {canWrite && selected.size > 0 && (
        <div className="card p-3 flex flex-wrap items-center gap-3">
          <span className="text-sm text-dark-text">{selected.size} selected</span>
          <select className="input w-auto" value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value)} aria-label="Status for the selected findings">
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                Mark as {s}
              </option>
            ))}
          </select>
          <button className="btn-primary" disabled={busy} onClick={applyBulk}>
            {busy ? 'Updating...' : 'Apply'}
          </button>
        </div>
      )}

      {!canWrite && (
        <p className="text-xs text-dark-muted">You have viewer access; triage actions require an analyst or admin token.</p>
      )}

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              {canWrite && (
                <th className="w-10">
                  <input
                    type="checkbox"
                    checked={findings.length > 0 && selected.size === findings.length}
                    onChange={selectAll}
                    aria-label="Select all findings"
                  />
                </th>
              )}
              <th>Severity</th>
              <th>Rule</th>
              <th>Repository</th>
              <th>File</th>
              <th>Status</th>
              <th>Risk</th>
              <th>First seen</th>
            </tr>
          </thead>
          <tbody>
            {loading && findings.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-dark-muted">
                  Loading findings...
                </td>
              </tr>
            ) : findings.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-dark-muted">
                  No findings found.
                </td>
              </tr>
            ) : (
              findings.map((f: any) => (
                <tr key={f.id}>
                  {canWrite && (
                    <td onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={selected.has(String(f.id))} onChange={() => toggle(String(f.id))} aria-label={`Select finding ${f.id}`} />
                    </td>
                  )}
                  <td onClick={() => navigate(`/findings/${f.id}`)}>
                    <span className="badge" style={{ color: getSeverityColor(f.severity) }}>
                      {formatSeverity(f.severity)}
                    </span>
                  </td>
                  <td onClick={() => navigate(`/findings/${f.id}`)}>
                    <Link to={`/findings/${f.id}`} className="text-primary-400 hover:underline">
                      {f.rule_name || f.rule_id}
                    </Link>
                    <div className="text-xs text-dark-muted">{f.category}</div>
                  </td>
                  <td className="text-dark-muted">{f.repo_full_name || f.repo || '-'}</td>
                  <td className="text-dark-muted text-xs max-w-xs truncate">{f.file_path}</td>
                  <td className="capitalize text-dark-muted">{String(f.status || '').replace(/_/g, ' ')}</td>
                  <td className="text-dark-muted">{f.risk_score ?? '-'}</td>
                  <td className="text-dark-muted text-xs">{formatDate(f.first_seen_at)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between text-sm text-dark-muted">
        <span>
          Page {page} of {totalPages}
        </span>
        <div className="flex gap-2">
          <button className="btn-secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
            Previous
          </button>
          <button className="btn-secondary" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
            Next
          </button>
        </div>
      </div>
    </div>
  );
}

export default Findings;
