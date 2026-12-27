import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Shield, FileText, Zap, Terminal, Play, Pause, Square as Stop, Trash2 as Trash2Icon, GitBranch, History } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const POLICY_COLUMNS = [
  { key: 'name', header: 'Policy Name', minWidth: '200px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'framework', header: 'Framework', width: '140px' },
  { key: 'rules_count', header: 'Rules', width: '80px', align: 'right' },
  { key: 'last_evaluated', header: 'Last Evaluated', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const RULE_COLUMNS = [
  { key: 'id', header: 'Rule ID', width: '120px' },
  { key: 'name', header: 'Name', minWidth: '200px' },
  { key: 'policy', header: 'Policy', minWidth: '200px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'language', header: 'Language', width: '120px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'actions', header: '', width: '100px' },
];

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function Policy() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'policies' | 'rules' | 'evaluation' | 'templates'>('policies');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    type: [] as string[],
    severity: [] as string[],
    status: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'name', direction: 'asc' });

  const { data: policiesData, isLoading: policiesLoading, error: policiesError, refetch: refetchPolicies } = useQuery({
    queryKey: ['policies', search, filters],
    queryFn: () => api.get('/policy', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: rulesData, isLoading: rulesLoading, error: rulesError, refetch: refetchRules } = useQuery({
    queryKey: ['policy-rules', search, filters],
    queryFn: () => api.get('/policy/rules', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: evaluationsData } = useQuery({
    queryKey: ['policy-evaluations'],
    queryFn: () => api.get('/policy/evaluations'),
    refetchInterval: 60000,
  });

  const evaluatePolicy = useMutation({
    mutationFn: (policyId: string) => api.post(`/policy/${policyId}/evaluate`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      queryClient.invalidateQueries({ queryKey: ['policy-evaluations'] });
      toast.success('Policy evaluation triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to evaluate policy'),
  });

  const evaluateAll = useMutation({
    mutationFn: () => api.post('/policy/evaluate-all'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policy-evaluations'] });
      toast.success('All policies evaluated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to evaluate policies'),
  });

  const createPolicy = useMutation({
    mutationFn: (data: any) => api.post('/policy', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      toast.success('Policy created');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to create policy'),
  });

  const deletePolicy = useMutation({
    mutationFn: (id: string) => api.delete(`/policy/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      toast.success('Policy deleted');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to delete policy'),
  });

  const deleteRule = useMutation({
    mutationFn: (id: string) => api.delete(`/policy/rules/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policy-rules'] });
      toast.success('Rule deleted');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to delete rule'),
  });

  const filteredPolicies = useMemo(() => {
    if (!policiesData?.data) return [];
    let results = policiesData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(p =>
        p.name?.toLowerCase().includes(s) ||
        p.type?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [policiesData, search]);

  const filteredRules = useMemo(() => {
    if (!rulesData?.data) return [];
    let results = rulesData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(r =>
        r.name?.toLowerCase().includes(s) ||
        r.policy?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [rulesData, search]);

  const policyCount = (policiesData?.data || []).length;
  const enabledPolicyCount = (policiesData?.data || []).filter((p: any) => p.status === 'active').length;
  const ruleCount = (rulesData?.data || []).length;
  const evaluationCount = (evaluationsData?.data || []).length;

  if (activeTab === 'policies' && policiesError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load policies</h3>
        <p className="text-dark-muted mb-4">{policiesError.message}</p>
        <button onClick={() => refetchPolicies()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'rules' && rulesError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load rules</h3>
        <p className="text-dark-muted mb-4">{rulesError.message}</p>
        <button onClick={() => refetchRules()} className="btn-primary">Retry</button>
      </div>
    );
  }

  const STATUS_COLORS = {
    enabled: 'bg-green-500/20 text-green-300 border-green-500/30',
    disabled: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
    draft: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  };

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Policy Engine</h1>
          <p className="page-subtitle">Manage security policies and rules with OPA/Rego</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchPolicies()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
          <button className="btn-primary" onClick={() => navigate('/policy/new')}>
            <Plus className="w-4 h-4 mr-2" />
            Create Policy
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Policies</p>
              <p className="text-2xl font-bold text-dark-text">{policyCount}</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Shield className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Enabled</p>
              <p className="text-2xl font-bold text-green-400">{enabledPolicyCount}</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <CheckCircle className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Rules</p>
              <p className="text-2xl font-bold text-blue-400">{ruleCount}</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <FileText className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Evaluations Today</p>
              <p className="text-2xl font-bold text-purple-400">{evaluationCount}</p>
            </div>
            <div className="p-3 rounded-xl bg-purple-500/20">
              <Zap className="w-6 h-6 text-purple-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('policies')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'policies' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Shield className="w-4 h-4 mr-2 inline" />
          Policies
        </button>
        <button
          onClick={() => setActiveTab('rules')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'rules' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <FileText className="w-4 h-4 mr-2 inline" />
          Rules
        </button>
        <button
          onClick={() => setActiveTab('evaluation')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'evaluation' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Zap className="w-4 h-4 mr-2 inline" />
          Evaluation
        </button>
        <button
          onClick={() => setActiveTab('templates')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'templates' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <GitBranch className="w-4 h-4 mr-2 inline" />
          Templates
        </button>
      </div>

      {activeTab === 'policies' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search policies... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search policies" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-primary" onClick={() => navigate('/policy/new')}>
                <Plus className="w-4 h-4 mr-2" />
                Create Policy
              </button>
              <button onClick={() => refetchPolicies()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Policies Table */}
          <div className="card">
            <DataTable
              columns={POLICY_COLUMNS}
              data={filteredPolicies}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return <span className="text-sm text-dark-muted">{row.type}</span>;
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'status':
                    return (
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'last_evaluated':
                    return row.last_evaluated ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_evaluated)}</span> : <span className="text-right text-dark-muted">Never</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => evaluatePolicy(row.id)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="Evaluate"
                        >
                          <Zap className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/policy/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/policy/${row.id}/edit`)}
                          className="p-1.5 rounded hover:bg-gray-500/10 text-gray-400 hover:text-gray-300 transition-colors"
                          title="Edit"
                        >
                          <Edit className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => deletePolicy.mutate(row.id)}
                          className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                          title="Delete"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No policies found"
              loading={policiesLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'rules' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search rules... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search rules" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-primary" onClick={() => navigate('/policy/rules/new')}>
                <Plus className="w-4 h-4 mr-2" />
                Create Rule
              </button>
              <button onClick={() => refetchRules()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Rules Table */}
          <div className="card">
            <DataTable
              columns={RULE_COLUMNS}
              data={filteredRules}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'policy':
                    return <span className="text-sm text-dark-muted">{row.policy}</span>;
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'status':
                    return (
                      <span className={`badge ${row.status === 'active' ? 'bg-green-500/20 text-green-300 border-green-500/30' : 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/policy/rules/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/policy/rules/${row.id}/edit`)}
                          className="p-1.5 rounded hover:bg-gray-500/10 text-gray-400 hover:text-gray-300 transition-colors"
                          title="Edit"
                        >
                          <Edit className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => deleteRule(row.id)}
                          className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                          title="Delete"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No rules found"
              loading={rulesLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'evaluation' && (
        <div className="space-y-6">
          {/* Evaluate All */}
          <div className="card p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <Zap className="w-5 h-5" />
                Policy Evaluation
              </h3>
              <button
                onClick={() => evaluateAll.mutate()}
                disabled={evaluateAll.isPending}
                className="btn-primary"
              >
                <Zap className="w-4 h-4 mr-2" /> Evaluate All Policies
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="card p-4 border-l-4 border-blue-500">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-dark-muted">Total Evaluations</p>
                    <p className="text-3xl font-bold text-blue-400">0</p>
                  </div>
                  <div className="p-3 rounded-xl bg-blue-500/20">
                    <Zap className="w-6 h-6 text-blue-400" />
                  </div>
                </div>
              </div>
              <div className="card p-4 border-l-4 border-green-500">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-dark-muted">Passed</p>
                    <p className="text-3xl font-bold text-green-400">0</p>
                  </div>
                  <div className="p-3 rounded-xl bg-green-500/20">
                    <CheckCircle className="w-6 h-6 text-green-400" />
                  </div>
                </div>
              </div>
              <div className="card p-4 border-l-4 border-red-500">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-dark-muted">Failed</p>
                    <p className="text-3xl font-bold text-red-400">0</p>
                  </div>
                  <div className="p-3 rounded-xl bg-red-500/20">
                    <AlertCircle className="w-6 h-6 text-red-400" />
                  </div>
                </div>
              </div>
              <div className="card p-4 border-l-4 border-yellow-500">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-dark-muted">Skipped</p>
                    <p className="text-3xl font-bold text-yellow-400">0</p>
                  </div>
                  <div className="p-3 rounded-xl bg-yellow-500/20">
                    <AlertTriangle className="w-6 h-6 text-yellow-400" />
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Evaluation History */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <History className="w-5 h-5" />
                Evaluation History
              </h3>
            </div>
            <div className="p-6">
              <div className="text-center py-12">
                <Zap className="text-4xl mb-4 block text-primary-400" />
                <p className="text-lg font-medium text-dark-text mb-2">No evaluations yet</p>
                <p className="text-dark-muted">Run policy evaluations to see history here</p>
              </div>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'templates' && (
        <div className="card">
          <div className="p-6 border-b border-dark-border flex items-center justify-between">
            <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
              <GitBranch className="w-5 h-5" />
              Policy Templates
            </h3>
            <button className="btn-primary" onClick={() => navigate('/policy/templates/new')}>
              <Plus className="w-4 h-4 mr-2" />
              Create Template
            </button>
          </div>
          <div className="p-6">
            <div className="text-center py-12">
              <GitBranch className="text-4xl mb-4 block text-primary-400" />
              <p className="text-lg font-medium text-dark-text mb-2">No templates yet</p>
              <p className="text-dark-muted">Create policy templates to standardize security rules</p>
            </div>
          </div>
        </div>
      )}

      <div className="fixed bottom-4 right-4 z-50">
        <button
          onClick={() => navigate('/policy/new')}
          className="btn-primary rounded-full p-4 shadow-lg"
          title="Create New Policy"
        >
          <Plus className="w-6 h-6" />
        </button>
      </div>
    </div>
  );
}

export default Policy;