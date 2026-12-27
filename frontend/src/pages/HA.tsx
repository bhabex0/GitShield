import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, HardDrive, Shield, Zap, Database, Server, HardDrive as HardDriveIcon, ZapOff, ShieldAlert, BarChart2, Target, Layers, Network, ZapOff as ZapOffIcon, ShieldAlert as ShieldAlertIcon, GitBranch, Cloud, Database as DatabaseIcon, History, Heart } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const REPLICA_COLUMNS = [
  { key: 'name', header: 'Replica', minWidth: '200px' },
  { key: 'region', header: 'Region', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'lag', header: 'Lag', width: '120px', align: 'right' },
  { key: 'last_sync', header: 'Last Sync', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const BACKUP_COLUMNS = [
  { key: 'name', header: 'Backup Job', minWidth: '200px' },
  { key: 'schedule', header: 'Schedule', width: '140px' },
  { key: 'last_run', header: 'Last Run', width: '160px', align: 'right' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'size', header: 'Size', width: '120px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const STATUS_COLORS = {
  healthy: 'bg-green-500/20 text-green-300 border-green-500/30',
  degraded: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  pending: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  offline: 'bg-red-500/20 text-red-300 border-red-500/30',
  ready: 'bg-green-500/20 text-green-300 border-green-500/30',
  not_ready: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  syncing: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  synced: 'bg-green-500/20 text-green-300 border-green-500/30',
  lagging: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  failed: 'bg-red-500/20 text-red-300 border-red-500/30',
};

export function HA() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'replicas' | 'backups' | 'failover' | 'health'>('replicas');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    region: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'name', direction: 'asc' });

  const { data: replicasData, isLoading: replicasLoading, error: replicasError, refetch: refetchReplicas } = useQuery({
    queryKey: ['ha-replicas', search, filters],
    queryFn: () => api.get('/ha/replicas', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: backupsData, isLoading: backupsLoading, error: backupsError, refetch: refetchBackups } = useQuery({
    queryKey: ['ha-backups', search, filters],
    queryFn: () => api.get('/ha/backups', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: haHealth } = useQuery({
    queryKey: ['ha-health'],
    queryFn: () => api.get('/ha/health'),
    refetchInterval: 30000,
  });

  const { data: failoverHistory } = useQuery({
    queryKey: ['ha-failover-history'],
    queryFn: () => api.get('/ha/failover-history'),
    refetchInterval: 60000,
  });

  const triggerFailover = useMutation({
    mutationFn: (replicaId: string) => api.post(`/ha/replicas/${replicaId}/failover`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ha-replicas'] });
      toast.success('Failover initiated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to initiate failover'),
  });

  const triggerBackup = useMutation({
    mutationFn: (backupId: string) => api.post(`/ha/backups/${backupId}/run`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ha-backups'] });
      toast.success('Backup triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger backup'),
  });

  const syncReplicas = useMutation({
    mutationFn: () => api.post('/ha/replicas/sync'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ha-replicas'] });
      toast.success('Replica sync initiated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to sync replicas'),
  });

  const filteredReplicas = useMemo(() => {
    const rows = replicasData?.data || [];
    if (!search) return rows;
    const needle = search.toLowerCase();
    return rows.filter((row: any) =>
      (row.name || '').toLowerCase().includes(needle) ||
      (row.region || '').toLowerCase().includes(needle)
    );
  }, [replicasData, search]);

  const filteredBackups = useMemo(() => {
    const rows = backupsData?.data || [];
    if (!search) return rows;
    const needle = search.toLowerCase();
    return rows.filter((row: any) =>
      (row.name || '').toLowerCase().includes(needle) ||
      (row.schedule || '').toLowerCase().includes(needle)
    );
  }, [backupsData, search]);

  const healthRows = useMemo(() => haHealth?.data || [], [haHealth]);

  const haHealthy = haHealth?.overall_healthy === true;
  const haStatusLabel = haHealth?.overall_healthy === true
    ? 'Healthy'
    : haHealth?.overall_healthy === false ? 'Degraded' : 'Unknown';
  const healthCheck = (name: string) => {
    const row = healthRows.find((entry: any) => String(entry.component || '').toLowerCase().includes(name));
    if (!row) return null;
    return row.status === 'healthy' ? 'Healthy' : row.status === 'degraded' ? 'Degraded' : 'Unhealthy';
  };
  const replicaCount = (replicasData?.data || []).length;
  const maxLag = useMemo(() => {
    const lags = (replicasData?.data || [])
      .map((row: any) => Number(row.lag))
      .filter((lag: number) => Number.isFinite(lag) && lag >= 0);
    return lags.length ? Math.max(...lags) : 0;
  }, [replicasData]);

  if (activeTab === 'replicas' && replicasError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load replicas</h3>
        <p className="text-dark-muted mb-4">{replicasError.message}</p>
        <button onClick={() => refetchReplicas()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'backups' && backupsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load backups</h3>
        <p className="text-dark-muted mb-4">{backupsError.message}</p>
        <button onClick={() => refetchBackups()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">High Availability & Disaster Recovery</h1>
          <p className="page-subtitle">Manage replicas, failover, backups, and disaster recovery</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchReplicas()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* HA Status Overview */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4 border-l-4 border-green-500">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">HA Status</p>
              <p className={`text-2xl font-bold ${haHealthy ? 'text-green-400' : 'text-yellow-400'}`}>{haStatusLabel}</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <Shield className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4 border-l-4 border-blue-500">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Primary Cluster</p>
              <p className="text-xl font-bold text-blue-400">{replicaCount ? 'Healthy' : 'Single node'}</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Database className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4 border-l-4 border-green-500">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Failover Time</p>
              <p className="text-2xl font-bold text-green-400">n/a</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <Zap className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4 border-l-4 border-purple-500">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">RPO</p>
              <p className="text-2xl font-bold text-purple-400">{replicaCount ? `${maxLag}s` : 'n/a'}</p>
            </div>
            <div className="p-3 rounded-xl bg-purple-500/20">
              <Target className="w-6 h-6 text-purple-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('replicas')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'replicas' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <HardDriveIcon className="w-4 h-4 mr-2 inline" />
          Replicas
        </button>
        <button
          onClick={() => setActiveTab('backups')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'backups' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <HardDriveIcon className="w-4 h-4 mr-2 inline" />
          Backups
        </button>
        <button
          onClick={() => setActiveTab('failover')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'failover' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <ZapOffIcon className="w-4 h-4 mr-2 inline" />
          Failover
        </button>
        <button
          onClick={() => setActiveTab('health')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'health' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <ShieldAlertIcon className="w-4 h-4 mr-2 inline" />
          Health
        </button>
      </div>

      {activeTab === 'replicas' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search replicas... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search replicas" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchReplicas()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
              <button onClick={() => syncReplicas.mutate()} disabled={syncReplicas.isPending} className="btn-secondary">
                <RefreshCw className="w-4 h-4 mr-2" /> Sync All
              </button>
            </div>
          </div>

          {/* Replicas Table */}
          <div className="card">
            <DataTable
              columns={REPLICA_COLUMNS}
              data={filteredReplicas}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'status':
                    return (
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'lag':
                    return (
                      <span className={`font-mono ${row.lag > 1000 ? 'text-red-400' : row.lag > 100 ? 'text-yellow-400' : 'text-green-400'}`}>
                        {row.lag} ms
                      </span>
                    );
                  case 'last_sync':
                    return row.last_sync ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_sync)}</span> : <span className="text-right text-dark-muted">Never</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/ha/replicas/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => triggerFailover.mutate(row.id)}
                          disabled={row.status !== 'synced'}
                          className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                          title="Failover"
                        >
                          <ZapOff className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No replicas found"
              loading={replicasLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'backups' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search backups... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search backups" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-primary" onClick={() => navigate('/ha/backups/new')}>
                <Plus className="w-4 h-4 mr-2" />
                Create Backup Job
              </button>
              <button onClick={() => refetchBackups()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Backups Table */}
          <div className="card">
            <DataTable
              columns={BACKUP_COLUMNS}
              data={filteredBackups}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'status':
                    return (
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'last_run':
                    return row.last_run ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_run)}</span> : <span className="text-right text-dark-muted">Never</span>;
                  case 'size':
                    return <span className="text-right font-mono">{row.size ? `${(row.size / 1024 / 1024).toFixed(2)} GB` : 'N/A'}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => triggerBackup.mutate(row.id)}
                          disabled={row.status === 'running'}
                          className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                          title="Run Now"
                        >
                          <Zap className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/ha/backups/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No backup jobs found"
              loading={backupsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'failover' && (
        <div className="space-y-6">
          {/* Failover Overview */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="card p-4 border-l-4 border-green-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Failover Time</p>
                  <p className="text-2xl font-bold text-green-400">n/a</p>
                </div>
                <div className="p-3 rounded-xl bg-green-500/20">
                  <Zap className="w-6 h-6 text-green-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-blue-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">RPO</p>
                  <p className="text-2xl font-bold text-purple-400">{replicaCount ? `${maxLag}s` : 'n/a'}</p>
                </div>
                <div className="p-3 rounded-xl bg-purple-500/20">
                  <Target className="w-6 h-6 text-purple-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-yellow-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">RTO</p>
                  <p className="text-2xl font-bold text-yellow-400">&lt; 5min</p>
                </div>
                <div className="p-3 rounded-xl bg-yellow-500/20">
                  <Target className="w-6 h-6 text-yellow-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-red-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Last Failover</p>
                  <p className="text-2xl font-bold text-red-400">Never</p>
                </div>
                <div className="p-3 rounded-xl bg-red-500/20">
                  <ZapOff className="w-6 h-6 text-red-400" />
                </div>
              </div>
            </div>
          </div>

          {/* Failover Actions */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <ZapOff className="w-5 h-5" />
                Failover Actions
              </h3>
            </div>
            <div className="p-6">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="card p-6 border border-green-500/30">
                  <h3 className="text-lg font-semibold text-green-400 mb-2 flex items-center gap-2">
                    <CheckCircle className="w-5 h-5" />
                    Planned Failover
                  </h3>
                  <p className="text-dark-muted mb-4">Perform a controlled failover to replica with zero data loss</p>
                  <button className="btn-primary" disabled>
                    <Zap className="w-4 h-4 mr-2" /> Initiate Planned Failover
                  </button>
                </div>
                <div className="card p-6 border border-red-500/30">
                  <h3 className="text-lg font-semibold text-red-400 mb-2 flex items-center gap-2">
                    <AlertTriangle className="w-5 h-5" />
                    Emergency Failover
                  </h3>
                  <p className="text-dark-muted mb-4">Emergency failover with potential data loss - use only in disaster scenarios</p>
                  <button className="btn-secondary text-red-400 border-red-500/30 hover:bg-red-500/10" disabled>
                    <ZapOff className="w-4 h-4 mr-2" /> Emergency Failover
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Failover History */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <History className="w-5 h-5" />
                Failover History
              </h3>
            </div>
            <div className="p-6">
              {(failoverHistory?.data || []).length === 0 ? (
                <div className="text-center py-12">
                  <span className="text-4xl mb-4 block">📜</span>
                  <p className="text-lg font-medium text-dark-text mb-2">No failover history yet</p>
                  <p className="text-dark-muted">Failover events will appear here</p>
                </div>
              ) : (
                <ul className="space-y-2">
                  {(failoverHistory?.data || []).map((event: any) => (
                    <li key={event.id} className="flex items-center justify-between gap-4 py-2 border-b border-dark-border/50 last:border-0">
                      <div className="min-w-0">
                        <p className="text-sm text-dark-text truncate">{event.id}</p>
                        <p className="text-xs text-dark-muted">
                          {event.created_at ? formatRelativeTime(event.created_at) : 'unknown'} • {Math.round((event.size_bytes || 0) / 1024)} KB
                        </p>
                      </div>
                      <span className="badge bg-blue-500/20 text-blue-300 border-blue-500/30">failover</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'health' && (
        <div className="space-y-6">
          {/* Health Overview */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="card p-4 border-l-4 border-green-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Overall Health</p>
                  <p className={`text-2xl font-bold ${haHealthy ? 'text-green-400' : 'text-yellow-400'}`}>{haStatusLabel}</p>
                </div>
                <div className="p-3 rounded-xl bg-green-500/20">
                  <CheckCircle className="w-6 h-6 text-green-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-blue-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Primary DB</p>
                  <p className="text-xl font-bold text-blue-400">{healthCheck('database') || 'not checked'}</p>
                </div>
                <div className="p-3 rounded-xl bg-blue-500/20">
                  <Database className="w-6 h-6 text-blue-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-green-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Replication</p>
                  <p className="text-2xl font-bold text-green-400">{healthCheck('replication') || 'not checked'}</p>
                </div>
                <div className="p-3 rounded-xl bg-green-500/20">
                  <RefreshCw className="w-6 h-6 text-green-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-purple-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Backups</p>
                  <p className="text-2xl font-bold text-purple-400">{healthCheck('backup') || 'not checked'}</p>
                </div>
                <div className="p-3 rounded-xl bg-purple-500/20">
                  <HardDrive className="w-6 h-6 text-purple-400" />
                </div>
              </div>
            </div>
          </div>

          {/* Component Health */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <Heart className="w-5 h-5" />
                Component Health
              </h3>
            </div>
            <div className="p-6">
              <DataTable
                columns={[
                  { key: 'component', header: 'Component', minWidth: '200px' },
                  { key: 'status', header: 'Status', width: '120px' },
                  { key: 'last_check', header: 'Last Check', width: '160px', align: 'right' },
                  { key: 'details', header: 'Details', minWidth: '200px' },
                ]}
                data={healthRows}
                sortConfig={sortConfig}
                onSort={() => {}}
                renderCell={(column, row) => {
                  switch (column.key) {
                    case 'status':
                      return (
                        <span className={`badge ${row.status === 'healthy' ? 'bg-green-500/20 text-green-300 border-green-500/30' : row.status === 'degraded' ? 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30' : 'bg-red-500/20 text-red-300 border-red-500/30'}`}>
                          {row.status}
                        </span>
                      );
                    case 'last_check':
                      return row.last_check ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_check)}</span> : <span className="text-right text-dark-muted">Never</span>;
                    case 'details':
                      return <span className="text-dark-muted">{row.details}</span>;
                    default:
                      return <span>{row[column.key]}</span>;
                  }
                }}
                emptyMessage="No health checks configured"
                loading={false}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default HA;