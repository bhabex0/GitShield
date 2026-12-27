import { useState, FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Play } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

export function Scans() {
  const { hasRole } = useAuthStore();
  const canScan = hasRole('analyst');
  const { data, loading, error, reload } = useApiData(() => api.getScans(), []);
  const { data: schedules, reload: reloadSchedules } = useApiData(() => api.getScanSchedules(), []);
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState('');
  const [intervalMinutes, setIntervalMinutes] = useState(60);

  const scans: any[] = data?.items || [];
  const scheduleItems: any[] = schedules?.items || schedules?.schedules || [];

  const trigger = async () => {
    setBusy(true);
    try {
      const res = await api.triggerScan();
      toast.success(res?.message || 'Scan triggered');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const createSchedule = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    try {
      await api.createScanSchedule({ name: name.trim(), interval_minutes: Number(intervalMinutes) || 60, enabled: true });
      toast.success('Schedule created');
      setName('');
      reloadSchedules();
    } catch {
      // handled
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-dark-text">Scans</h1>
          <p className="text-sm text-dark-muted">{data?.total ?? scans.length} scan(s) recorded. Scans run synchronously against monitored users/repos.</p>
        </div>
        {canScan && (
          <button className="btn-primary" onClick={trigger} disabled={busy}>
            <Play className="w-4 h-4" /> {busy ? 'Triggering...' : 'Trigger scan'}
          </button>
        )}
      </div>

      {!canScan && <p className="text-xs text-dark-muted">Viewer role: triggering scans requires analyst/admin access.</p>}
      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Status</th>
              <th>Started</th>
              <th>Completed</th>
              <th>Users</th>
              <th>Repos</th>
              <th>Files</th>
              <th>Findings</th>
            </tr>
          </thead>
          <tbody>
            {loading && scans.length === 0 ? (
              <tr><td colSpan={8} className="py-8 text-center text-dark-muted">Loading scans...</td></tr>
            ) : scans.length === 0 ? (
              <tr><td colSpan={8} className="py-8 text-center text-dark-muted">No scans yet.</td></tr>
            ) : (
              scans.map((s) => (
                <tr key={s.id}>
                  <td>
                    <Link to={`/scans/${s.id}`} className="text-primary-400 hover:underline">#{s.id}</Link>
                    <div className="text-xs text-dark-muted">{s.scan_uuid}</div>
                  </td>
                  <td className="capitalize">{s.status}</td>
                  <td className="text-dark-muted text-xs">{formatDate(s.started_at)}</td>
                  <td className="text-dark-muted text-xs">{s.completed_at ? formatDate(s.completed_at) : '-'}</td>
                  <td>{s.total_users ?? 0}</td>
                  <td>{s.total_repos ?? 0}</td>
                  <td>{s.total_files ?? 0}</td>
                  <td>{s.total_findings ?? 0}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {canScan && (
        <div className="card p-5 space-y-4 max-w-2xl">
          <h2 className="font-semibold text-dark-text">Scheduled scans</h2>
          <form onSubmit={createSchedule} className="flex flex-wrap gap-2 items-end">
            <div className="flex-1 min-w-[180px]">
              <label className="label" htmlFor="lbl-name">Name</label>
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Hourly GitHub scan" id="lbl-name" />
            </div>
            <div>
              <label className="label" htmlFor="lbl-interval-minutes">Interval (minutes)</label>
              <input className="input w-32" type="number" min={1} value={intervalMinutes} onChange={(e) => setIntervalMinutes(Number(e.target.value))} id="lbl-interval-minutes" />
            </div>
            <button className="btn-primary" type="submit">Add schedule</button>
          </form>
          {scheduleItems.length === 0 ? (
            <p className="text-sm text-dark-muted">No schedules configured.</p>
          ) : (
            <ul className="space-y-2">
              {scheduleItems.map((s: any) => (
                <li key={s.id} className="flex items-center justify-between text-sm">
                  <span>
                    {s.name} · every {s.interval_minutes} min · {s.enabled ? 'enabled' : 'disabled'}
                  </span>
                  <button
                    className="btn-secondary text-xs"
                    onClick={async () => {
                      await api.deleteScanSchedule(String(s.id));
                      toast.success('Schedule deleted');
                      reloadSchedules();
                    }}
                  >
                    Delete
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

export default Scans;
