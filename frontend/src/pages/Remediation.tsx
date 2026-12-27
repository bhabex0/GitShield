import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Wrench, Shield, Zap, Terminal, GitBranch, Link as LinkIcon, RotateCcw } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const REMEDIATION_COLUMNS = [
  { key: 'id', header: 'ID', width: '100px' },
  { key: 'finding_id', header: 'Finding', width: '140px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'assignee', header: 'Assignee', width: '140px' },
  { key: 'created_at', header: 'Created', width: '160px', align: 'right' },
  { key: 'completed_at', header: 'Completed', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const ACTION_COLUMNS = [
  { key: 'id', header: 'ID', width: '100px' },
  { key: 'remediation_id', header: 'Remediation', width: '120px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'command', header: 'Command', minWidth: '300px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'started_at', header: 'Started', width: '160px', align: 'right' },
  { key: 'completed_at', header: 'Completed', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const STATUS_COLORS = {
  pending: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  approved: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  in_progress: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  completed: 'bg-green-500/20 text-green-300 border-green-500/30',
  failed: 'bg-red-500/20 text-red-300 border-red-500/30',
  rolled_back: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  cancelled: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

const ACTION_TYPE_COLORS = {
  auto_fix: 'bg-green-500/20 text-green-300 border-green-500/30',
  script: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  manual: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  revert: 'bg-red-500/20 text-red-300 border-red-500/30',
};

export function Remediation() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'remediations' | 'actions' | 'templates' | 'history'>('remediations');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    type: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'created_at', direction: 'desc' });

  const { data: remediationsData, isLoading: remediationsLoading, error: remediationsError, refetch: refetchRemediations } = useQuery({
    queryKey: ['remediations', search, filters],
    queryFn: () => api.get('/remediation', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: actionsData, isLoading: actionsLoading, error: actionsError, refetch: refetchActions } = useQuery({
    queryKey: ['remediation-actions', search, filters],
    queryFn: () => api.get('/remediation/actions', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: templatesData } = useQuery({
    queryKey: ['remediation-templates'],
    queryFn: () => api.get('/remediation/templates'),
    refetchInterval: 60000,
  });

  const executeRemediation = useMutation({
    mutationFn: (id: string) => api.post(`/remediation/${id}/execute`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['remediations'] });
      queryClient.invalidateQueries({ queryKey: ['remediation-actions'] });
      toast.success('Remediation executed');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to execute remediation'),
  });

  const rollbackAction = useMutation({
    mutationFn: (id: string) => api.post(`/remediation/actions/${id}/rollback`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['remediation-actions'] });
      toast.success('Action rolled back');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to rollback action'),
  });

  const retryAction = useMutation({
    mutationFn: (id: string) => api.post(`/remediation/actions/${id}/retry`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['remediation-actions'] });
      toast.success('Action retried');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to retry action'),
  });

  const approveRemediation = useMutation({
    mutationFn: (id: string) => api.post(`/remediation/${id}/approve`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['remediations'] });
      toast.success('Remediation approved');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to approve remediation'),
  });

  const filteredRemediations = useMemo(() => {
    if (!remediationsData?.data) return [];
    let results = remediationsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(r =>
        r.id?.toLowerCase().includes(s) ||
        r.finding_id?.toLowerCase().includes(s) ||
        r.assignee?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [remediationsData, search]);

  const filteredActions = useMemo(() => {
    if (!actionsData?.data) return [];
    let results = actionsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(a =>
        a.id?.toLowerCase().includes(s) ||
        a.remediation_id?.toLowerCase().includes(s) ||
        a.command?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [actionsData, search]);

  if (activeTab === 'remediations' && remediationsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load remediations</h3>
        <p className="text-dark-muted mb-4">{remediationsError.message}</p>
        <button onClick={() => refetchRemediations()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'actions' && actionsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load actions</h3>
        <p className="text-dark-muted mb-4">{actionsError.message}</p>
        <button onClick={() => refetchActions()} className="btn-primary">Retry</button>
      </div>
    );
  }

  const STATUS_COLORS = {
    pending: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
    approved: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
    in_progress: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
    completed: 'bg-green-500/20 text-green-300 border-green-500/30',
    failed: 'bg-red-500/20 text-red-300 border-red-500/30',
    rolled_back: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
    cancelled: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  };

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">AI Remediation Engine</h1>
          <p className="page-subtitle">Automated remediation workflows for security findings</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchRemediations()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
          <button className="btn-primary" onClick={() => navigate('/remediation/new')}>
            <Plus className="w-4 h-4 mr-2" />
            Create Remediation
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Remediations</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Shield className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">In Progress</p>
              <p className="text-2xl font-bold text-blue-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <RotateCcw className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Completed</p>
              <p className="text-2xl font-bold text-green-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <CheckCircle className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Failed</p>
              <p className="text-2xl font-bold text-red-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-red-500/20">
              <AlertCircle className="w-6 h-6 text-red-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('remediations')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'remediations' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Shield className="w-4 h-4 mr-2 inline" />
          Remediations
        </button>
        <button
          onClick={() => setActiveTab('actions')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'actions' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Terminal className="w-4 h-4 mr-2 inline" />
          Actions
        </button>
        <button
          onClick={() => setActiveTab('templates')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'templates' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <GitBranch className="w-4 h-4 mr-2 inline" />
          Templates
        </button>
        <button
          onClick={() => setActiveTab('history')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'history' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <RotateCcw className="w-4 h-4 mr-2 inline" />
          History
        </button>
      </div>

      {activeTab === 'remediations' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search remediations... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search remediations" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-primary" onClick={() => navigate('/remediation/new')}>
                <Plus className="w-4 h-4 mr-2" />
                Create Remediation
              </button>
              <button onClick={() => refetchRemediations()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Remediations Table */}
          <div className="card">
            <DataTable
              columns={REMEDIATION_COLUMNS}
              data={filteredRemediations}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return <span className="text-sm text-dark-muted">{row.type}</span>;
                  case 'status':
                    return (
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'created_at':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.created_at)}</span>;
                  case 'completed_at':
                    return row.completed_at ? <span className="text-right text-dark-muted">{formatRelativeTime(row.completed_at)}</span> : <span className="text-right text-dark-muted">-</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/remediation/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        {row.status === 'pending' && (
                          <button
                            onClick={() => approveRemediation(row.id)}
                            className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                            title="Approve"
                          >
                            <CheckCircle className="w-4 h-4" />
                          </button>
                        )}
                        {row.status === 'in_progress' && (
                          <button
                            onClick={() => executeRemediation.mutate(row.id)}
                            disabled={executeRemediation.isPending}
                            className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                            title="Execute"
                          >
                            <Zap className="w-4 h-4" />
                          </button>
                        )}
                        {row.status === 'completed' && (
                          <button
                            onClick={() => rollbackAction.mutate(row.id)}
                            className="p-1.5 rounded hover:bg-yellow-500/10 text-yellow-400 hover:text-yellow-300 transition-colors"
                            title="Rollback"
                          >
                            <RotateCcw className="w-4 h-4" />
                          </button>
                        )}
                        <button
                          onClick={() => navigate(`/remediation/${row.id}`)}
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
              emptyMessage="No remediations found"
              loading={remediationsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'actions' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search actions... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search actions" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchActions()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Actions Table */}
          <div className="card">
            <DataTable
              columns={ACTION_COLUMNS}
              data={filteredActions}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return (
                      <span className={`badge ${ACTION_TYPE_COLORS[row.type as keyof typeof ACTION_TYPE_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.type}
                      </span>
                    );
                  case 'status':
                    return (
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'command':
                    return <span className="font-mono text-sm text-dark-text truncate max-w-xs">{row.command}</span>;
                  case 'started_at':
                    return <span className="text-right text-dark-muted">{row.started_at ? formatRelativeTime(row.started_at) : 'N/A'}</span>;
                  case 'completed_at':
                    return row.completed_at ? <span className="text-right text-dark-muted">{formatRelativeTime(row.completed_at)}</span> : <span className="text-right text-dark-muted">-</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        {row.status === 'in_progress' && (
                          <button
                            onClick={() => rollbackAction.mutate(row.id)}
                            className="p-1.5 rounded hover:bg-yellow-500/10 text-yellow-400 hover:text-yellow-300 transition-colors"
                            title="Rollback"
                          >
                            <RotateCcw className="w-4 h-4" />
                          </button>
                        )}
                        {row.status === 'failed' && (
                          <button
                            onClick={() => retryAction(row.id)}
                            className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                            title="Retry"
                          >
                            <RefreshCw className="w-4 h-4" />
                          </button>
                        )}
                        <button
                          onClick={() => navigate(`/remediation/actions/${row.id}`)}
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
              emptyMessage="No actions found"
              loading={actionsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'templates' && (
        <div className="card">
          <div className="p-6 border-b border-dark-border flex items-center justify-between">
            <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
              <GitBranch className="w-5 h-5" />
              Remediation Templates
            </h3>
            <button className="btn-primary" onClick={() => navigate('/remediation/templates/new')}>
              <Plus className="w-4 h-4 mr-2" />
              Create Template
            </button>
          </div>
          <div className="p-6">
            <div className="text-center py-12">
              <GitBranch className="text-4xl mb-4 block text-primary-400" />
              <p className="text-lg font-medium text-dark-text mb-2">No templates yet</p>
              <p className="text-dark-muted">Create remediation templates to automate common fixes</p>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'history' && (
        <div className="card">
          <div className="p-6 border-b border-dark-border flex items-center justify-between">
            <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
              <RotateCcw className="w-5 h-5" />
              Remediation History
            </h3>
          </div>
          <div className="p-6">
            <div className="text-center py-12">
              <RotateCcw className="text-4xl mb-4 block text-primary-400" />
              <p className="text-lg font-medium text-dark-text mb-2">No remediation history yet</p>
              <p className="text-dark-muted">Executed remediations will appear here</p>
            </div>
          </div>
        </div>
      )}

      <div className="fixed bottom-4 right-4 z-50">
        <button
          onClick={() => navigate('/remediation/new')}
          className="btn-primary rounded-full p-4 shadow-lg"
          title="Create New Remediation"
        >
          <Plus className="w-6 h-6" />
        </button>
      </div>
    </div>
  );
}

export default Remediation;