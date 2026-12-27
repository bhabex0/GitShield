import { useState } from 'react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function HA() {
  const { hasRole } = useAuthStore();
  const canAdmin = hasRole('admin');
  const { data: status, loading, error, reload } = useApiData(() => api.getHAStatus(), []);
  const { data: health } = useApiData(() => api.getHAHealth(), []);
  const { data: backups } = useApiData(() => api.listBackups(), []);
  const [replicaPath, setReplicaPath] = useState('');
  const [busy, setBusy] = useState(false);

  const backupItems: any[] = backups?.items || backups?.backups || [];

  const doBackup = async () => {
    setBusy(true);
    try {
      const res = await api.triggerBackup({});
      toast.success(res?.message || 'Backup completed');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const doFailover = async () => {
    if (!replicaPath.trim()) {
      toast.error('Replica path is required');
      return;
    }
    if (!window.confirm('Prompt a failover to the given replica path? This changes the active database path on this host.')) return;
    setBusy(true);
    try {
      const res = await api.triggerFailover(replicaPath.trim());
      toast.success(res?.message || 'Failover triggered');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">High Availability & DR</h1>
        <p className="text-sm text-dark-muted">
          Single-host SQLite backup/replication helpers. This is not a multi-node cluster and does not claim RPO/RTO
          guarantees beyond file copies on this host.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {loading && !status ? (
        <div className="text-dark-muted">Loading HA status...</div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="card p-5">
            <h2 className="font-semibold text-dark-text mb-3">Node status</h2>
            <pre className="p-3 rounded-lg bg-dark-bg border border-dark-border text-xs overflow-x-auto">{JSON.stringify(status || {}, null, 2)}</pre>
          </div>
          <div className="card p-5">
            <h2 className="font-semibold text-dark-text mb-3">Health</h2>
            <pre className="p-3 rounded-lg bg-dark-bg border border-dark-border text-xs overflow-x-auto">{JSON.stringify(health || {}, null, 2)}</pre>
          </div>
        </div>
      )}

      {canAdmin ? (
        <div className="card p-5 space-y-4">
          <h2 className="font-semibold text-dark-text">Operations (admin)</h2>
          <div className="flex flex-wrap gap-2">
            <button className="btn-primary" disabled={busy} onClick={doBackup}>Trigger backup</button>
            <button
              className="btn-secondary"
              disabled={busy}
              onClick={async () => {
                try {
                  const res = await api.triggerReplicationSync();
                  toast.success(res?.message || 'Replication sync complete');
                  reload();
                } catch {
                  // handled
                }
              }}
            >
              Sync replication
            </button>
          </div>
          <div className="flex flex-wrap gap-2 items-end">
            <div className="flex-1 min-w-[240px]">
              <label className="label" htmlFor="lbl-replica-database-path-for-failover">Replica database path for failover</label>
              <input className="input" value={replicaPath} onChange={(e) => setReplicaPath(e.target.value)} placeholder="data/backups/....db" id="lbl-replica-database-path-for-failover" />
            </div>
            <button className="btn-danger" disabled={busy} onClick={doFailover}>Failover</button>
          </div>
        </div>
      ) : (
        <p className="text-xs text-dark-muted">Admin access is required for backup/failover operations.</p>
      )}

      <div className="card p-5">
        <h2 className="font-semibold text-dark-text mb-3">Backups</h2>
        {backupItems.length === 0 ? (
          <p className="text-sm text-dark-muted">No backups recorded.</p>
        ) : (
          <div className="table-container">
            <table className="table">
              <thead><tr><th>ID</th><th>Status</th><th>Created</th><th>Path</th></tr></thead>
              <tbody>
                {backupItems.map((b: any, i: number) => (
                  <tr key={b.id ?? i}>
                    <td>{b.id ?? b.job_id ?? i}</td>
                    <td>{b.status || '-'}</td>
                    <td className="text-xs text-dark-muted">{b.created_at || b.timestamp || '-'}</td>
                    <td className="text-xs text-dark-muted">{b.path || b.backup_path || b.file || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default HA;
