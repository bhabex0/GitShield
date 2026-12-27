import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Building, Users, Shield, Zap, HardDrive, Globe, Wrench, Terminal, Layers, ZapOff, ShieldAlert, BarChart2, Target, Network, Database, GitBranch, Cloud, Server, Database as DatabaseIcon } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const CLUSTER_COLUMNS = [
  { key: 'name', header: 'Cluster', minWidth: '200px' },
  { key: 'region', header: 'Region', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'nodes', header: 'Nodes', width: '100px', align: 'right' },
  { key: 'cpu_usage', header: 'CPU %', width: '100px', align: 'right' },
  { key: 'memory_usage', header: 'Memory %', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const NODE_COLUMNS = [
  { key: 'name', header: 'Node', minWidth: '200px' },
  { key: 'role', header: 'Role', width: '120px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'cpu', header: 'CPU %', width: '100px', align: 'right' },
  { key: 'memory', header: 'Memory %', width: '100px', align: 'right' },
  { key: 'pods', header: 'Pods', width: '80px', align: 'right' },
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

const REPLICA_COLUMNS = [
  { key: 'name', header: 'Replica', minWidth: '200px' },
  { key: 'region', header: 'Region', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'lag', header: 'Lag', width: '120px', align: 'right' },
  { key: 'last_sync', header: 'Last Sync', width: '160px', align: 'right' },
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

export function Enterprise() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'clusters' | 'nodes' | 'ha' | 'backup' | 'dr'>('clusters');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    region: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'name', direction: 'asc' });

  const { data: clustersData, isLoading: clustersLoading, error: clustersError, refetch: refetchClusters } = useQuery({
    queryKey: ['enterprise-clusters', search, filters],
    queryFn: () => api.get('/enterprise/clusters', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: nodesData, isLoading: nodesLoading, error: nodesError, refetch: refetchNodes } = useQuery({
    queryKey: ['enterprise-nodes', search, filters],
    queryFn: () => api.get('/enterprise/nodes', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: haData } = useQuery({
    queryKey: ['enterprise-ha'],
    queryFn: () => api.get('/enterprise/ha'),
    refetchInterval: 30000,
  });

  const { data: backupsData, isLoading: backupsLoading, error: backupsError, refetch: refetchBackups } = useQuery({
    queryKey: ['enterprise-backups', search, filters],
    queryFn: () => api.get('/enterprise/backups', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: replicasData, isLoading: replicasLoading, error: replicasError, refetch: refetchReplicas } = useQuery({
    queryKey: ['enterprise-replicas', search, filters],
    queryFn: () => api.get('/enterprise/replicas', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const triggerFailover = useMutation({
    mutationFn: (replicaId: string) => api.post(`/enterprise/replicas/${replicaId}/failover`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['enterprise-replicas'] });
      toast.success('Failover initiated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to initiate failover'),
  });

  const triggerBackup = useMutation({
    mutationFn: (backupId: string) => api.post(`/enterprise/backups/${backupId}/run`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['enterprise-backups'] });
      toast.success('Backup triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger backup'),
  });

  const syncReplicas = useMutation({
    mutationFn: () => api.post('/enterprise/replicas/sync'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['enterprise-replicas'] });
      toast.success('Replica sync initiated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to sync replicas'),
  });

  const filterRows = (rows: any[]) => {
    if (!search) return rows;
    const needle = search.toLowerCase();
    return rows.filter((row: any) =>
      Object.values(row || {}).some(
        (value: any) => typeof value === 'string' && value.toLowerCase().includes(needle)
      )
    );
  };

  const filteredClusters = useMemo(
    () => filterRows(clustersData?.data || []),
    [clustersData, search]
  );
  const filteredNodes = useMemo(
    () => filterRows(nodesData?.data || []),
    [nodesData, search]
  );
  const filteredBackups = useMemo(
    () => filterRows(backupsData?.data || []),
    [backupsData, search]
  );
  const filteredReplicas = useMemo(
    () => filterRows(replicasData?.data || []),
    [replicasData, search]
  );

  const enterpriseHealth = (haData?.health?.checks || {}) as Record<string, any>;
  const enterpriseChecks = Object.values(enterpriseHealth) as any[];
  const enterpriseHaHealthy = enterpriseChecks.length
    ? enterpriseChecks.every((check: any) => check?.healthy !== false)
    : haData?.health?.overall_healthy === true;
  const enterpriseHaLabel = enterpriseChecks.length
    ? (enterpriseHaHealthy ? 'Healthy' : 'Degraded')
    : (haData?.health?.overall_healthy === true ? 'Healthy' : 'Unknown');
  const enterpriseRole = String(haData?.status?.role || '');
  const enterpriseMaxLag = useMemo(() => {
    const lags = (replicasData?.data || [])
      .map((row: any) => Number(row.lag))
      .filter((lag: number) => Number.isFinite(lag) && lag >= 0);
    return lags.length ? Math.max(...lags) : null;
  }, [replicasData]);

  if (activeTab === 'clusters' && clustersError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load clusters</h3>
        <p className="text-dark-muted mb-4">{clustersError.message}</p>
        <button onClick={() => refetchClusters()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'nodes' && nodesError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load nodes</h3>
        <p className="text-dark-muted mb-4">{nodesError.message}</p>
        <button onClick={() => refetchNodes()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'backup' && backupsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load backups</h3>
        <p className="text-dark-muted mb-4">{backupsError.message}</p>
        <button onClick={() => refetchBackups()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'dr' && replicasError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load replicas</h3>
        <p className="text-dark-muted mb-4">{replicasError.message}</p>
        <button onClick={() => refetchReplicas()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Enterprise Platform</h1>
          <p className="page-subtitle">Manage clusters, high availability, disaster recovery, and backups</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchClusters()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Clusters</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <DatabaseIcon className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Nodes</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <Server className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">HA Replicas</p>
              <p className="text-2xl font-bold text-green-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <HardDrive className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Backup Jobs</p>
              <p className="text-2xl font-bold text-blue-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <HardDrive className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('clusters')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'clusters' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <DatabaseIcon className="w-4 h-4 mr-2 inline" />
          Clusters
        </button>
        <button
          onClick={() => setActiveTab('nodes')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'nodes' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Server className="w-4 h-4 mr-2 inline" />
          Nodes
        </button>
        <button
          onClick={() => setActiveTab('ha')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'ha' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Shield className="w-4 h-4 mr-2 inline" />
          HA / DR
        </button>
        <button
          onClick={() => setActiveTab('backup')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'backup' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <HardDrive className="w-4 h-4 mr-2 inline" />
          Backups
        </button>
        <button
          onClick={() => setActiveTab('dr')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'dr' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <ZapOff className="w-4 h-4 mr-2 inline" />
          Disaster Recovery
        </button>
      </div>

      {activeTab === 'clusters' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search clusters... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search clusters" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-primary" onClick={() => navigate('/enterprise/clusters/new')}>
                <Plus className="w-4 h-4 mr-2" />
                Add Cluster
              </button>
              <button onClick={() => refetchClusters()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Clusters Table */}
          <div className="card">
            <DataTable
              columns={CLUSTER_COLUMNS}
              data={filteredClusters}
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
                  case 'cpu_usage':
                    return <span className="text-right font-mono">{row.cpu_usage}%</span>;
                  case 'memory_usage':
                    return <span className="text-right font-mono">{row.memory_usage}%</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/enterprise/clusters/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/enterprise/clusters/${row.id}/nodes`)}
                          className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                          title="View Nodes"
                        >
                          <Server className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No clusters found"
              loading={clustersLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'nodes' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search nodes... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search nodes" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchNodes()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Nodes Table */}
          <div className="card">
            <DataTable
              columns={NODE_COLUMNS}
              data={filteredNodes}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'role':
                    return <span className="text-sm text-dark-muted">{row.role}</span>;
                  case 'status':
                    return (
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'cpu':
                    return <span className="text-right font-mono">{row.cpu}%</span>;
                  case 'memory':
                    return <span className="text-right font-mono">{row.memory}%</span>;
                  case 'pods':
                    return <span className="text-right font-mono">{row.pods}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/enterprise/nodes/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/enterprise/nodes/${row.id}/pods`)}
                          className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                          title="View Pods"
                        >
                          <Layers className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No nodes found"
              loading={nodesLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'ha' && (
        <div className="space-y-6">
          {/* HA Status Overview */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="card p-4 border-l-4 border-green-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">HA Status</p>
                  <p className={`text-2xl font-bold ${enterpriseHaHealthy ? 'text-green-400' : 'text-yellow-400'}`}>{enterpriseHaLabel}</p>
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
                  <p className="text-xl font-bold text-blue-400">{enterpriseRole || 'not reported'}</p>
                </div>
                <div className="p-3 rounded-xl bg-blue-500/20">
                  <DatabaseIcon className="w-6 h-6 text-blue-400" />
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
                  <p className="text-2xl font-bold text-purple-400">{enterpriseMaxLag !== null ? `${enterpriseMaxLag}s` : 'n/a'}</p>
                </div>
                <div className="p-3 rounded-xl bg-purple-500/20">
                  <Target className="w-6 h-6 text-purple-400" />
                </div>
              </div>
            </div>
          </div>

          {/* Replication Status */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <HardDrive className="w-5 h-5" />
                Replication Status
              </h3>
              <div className="flex items-center gap-2">
                <button onClick={() => syncReplicas.mutate()} disabled={syncReplicas.isPending} className="btn-secondary">
                  <RefreshCw className="w-4 h-4 mr-2" /> Sync Now
                </button>
              </div>
            </div>
            <div className="p-6">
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
                    case 'actions':
                      return (
                        <div className="flex items-center justify-end gap-1">
                          <button
                            onClick={() => navigate(`/enterprise/replicas/${row.id}`)}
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
          </div>
        </div>
      )}

      {activeTab === 'backup' && (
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
              <button className="btn-primary" onClick={() => navigate('/enterprise/backups/new')}>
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
                          onClick={() => navigate(`/enterprise/backups/${row.id}`)}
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

      {activeTab === 'dr' && (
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
                          onClick={() => navigate(`/enterprise/replicas/${row.id}`)}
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
    </div>
  );
}

export default Enterprise;