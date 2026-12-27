import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Link as LinkIcon, GitBranch, Package, Shield, Box, ShieldAlert } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const DEPENDENCY_COLUMNS = [
  { key: 'name', header: 'Package', minWidth: '200px' },
  { key: 'version', header: 'Version', width: '120px' },
  { key: 'latest_version', header: 'Latest', width: '120px' },
  { key: 'ecosystem', header: 'Ecosystem', width: '120px' },
  { key: 'license', header: 'License', width: '140px' },
  { key: 'vulnerabilities', header: 'Vulns', width: '100px', align: 'right' },
  { key: 'outdated', header: 'Outdated', width: '100px', align: 'center' },
  { key: 'actions', header: '', width: '100px' },
];

const VULN_COLUMNS = [
  { key: 'id', header: 'CVE / ID', width: '160px' },
  { key: 'package', header: 'Package', minWidth: '200px' },
  { key: 'installed_version', header: 'Installed', width: '120px' },
  { key: 'fixed_version', header: 'Fixed In', width: '120px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'cvss', header: 'CVSS', width: '80px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const POLICY_COLUMNS = [
  { key: 'name', header: 'Policy Name', minWidth: '200px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'severity', header: 'Severity', width: '120px' },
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

export function SupplyChain() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'dependencies' | 'vulnerabilities' | 'policies'>('dependencies');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    ecosystem: [] as string[],
    severity: [] as string[],
    outdated: false,
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'name', direction: 'asc' });

  const { data: depsData, isLoading: depsLoading, error: depsError, refetch: refetchDeps } = useQuery({
    queryKey: ['supply-chain-dependencies', search, filters],
    queryFn: () => api.get('/supply-chain/dependencies', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: vulnsData, isLoading: vulnsLoading, error: vulnsError, refetch: refetchVulns } = useQuery({
    queryKey: ['supply-chain-vulnerabilities', search, filters],
    queryFn: () => api.get('/supply-chain/vulnerabilities', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: policiesData, isLoading: policiesLoading, error: policiesError, refetch: refetchPolicies } = useQuery({
    queryKey: ['supply-chain-policies', search, filters],
    queryFn: () => api.get('/supply-chain/policies', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const scanDeps = useMutation({
    mutationFn: () => api.post('/supply-chain/scan'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['supply-chain-dependencies'] });
      queryClient.invalidateQueries({ queryKey: ['supply-chain-vulnerabilities'] });
      toast.success('Dependency scan triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger scan'),
  });

  const deletePolicy = useMutation({
    mutationFn: (id: string) => api.delete(`/supply-chain/policies/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['supply-chain-policies'] });
      toast.success('Policy deleted');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to delete policy'),
  });

  const filteredDeps = useMemo(() => {
    if (!depsData?.data) return [];
    let results = depsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(d =>
        d.name?.toLowerCase().includes(s) ||
        d.ecosystem?.toLowerCase().includes(s)
      );
    }
    if (filters.outdated) {
      results = results.filter(d => d.outdated);
    }
    return results;
  }, [depsData, search, filters]);

  const filteredVulns = useMemo(() => {
    if (!vulnsData?.data) return [];
    let results = vulnsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(v =>
        v.id?.toLowerCase().includes(s) ||
        v.package?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [vulnsData, search]);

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

  if (activeTab === 'dependencies' && depsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load dependencies</h3>
        <p className="text-dark-muted mb-4">{depsError.message}</p>
        <button onClick={() => refetchDeps()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'vulnerabilities' && vulnsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load vulnerabilities</h3>
        <p className="text-dark-muted mb-4">{vulnsError.message}</p>
        <button onClick={() => refetchVulns()} className="btn-primary">Retry</button>
      </div>
    );
  }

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

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Supply Chain Security</h1>
          <p className="page-subtitle">Monitor dependencies, vulnerabilities, and policies</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchDeps()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
          <button onClick={() => scanDeps.mutate()} disabled={scanDeps.isPending} className="btn-primary">
            <span className="w-4 h-4 mr-2">🔍</span> Scan Dependencies
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('dependencies')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'dependencies' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Package className="w-4 h-4 mr-2 inline" />
          Dependencies
        </button>
        <button
          onClick={() => setActiveTab('vulnerabilities')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'vulnerabilities' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <AlertTriangle className="w-4 h-4 mr-2 inline" />
          Vulnerabilities
        </button>
        <button
          onClick={() => setActiveTab('policies')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'policies' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <ShieldAlert className="w-4 h-4 mr-2 inline" />
          Policies
        </button>
      </div>

      {activeTab === 'dependencies' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search dependencies... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search dependencies" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <label className="flex items-center gap-2 text-sm text-dark-muted">
                <input
                  type="checkbox"
                  checked={filters.outdated}
                  onChange={e => setFilters(prev => ({ ...prev, outdated: e.target.checked }))}
                  className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                />
                <span>Show only outdated</span>
              </label>
              <button onClick={() => refetchDeps()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Dependencies Table */}
          <div className="card">
            <DataTable
              columns={DEPENDENCY_COLUMNS}
              data={filteredDeps}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'vulnerabilities':
                    const vulnCount = row.vulnerabilities || 0;
                    if (vulnCount === 0) return <span className="text-green-400">0</span>;
                    return <span className="text-red-400 font-medium">{vulnCount}</span>;
                  case 'outdated':
                    return (
                      <span className={`inline-flex items-center gap-1 ${row.outdated ? 'text-red-400' : 'text-green-400'}`}>
                        {row.outdated ? '⚠' : '✓'} {row.outdated ? 'Yes' : 'No'}
                      </span>
                    );
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/supply-chain/dependencies/${row.name}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <LinkIcon className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/supply-chain/dependencies/${row.name}/vulnerabilities`)}
                          className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                          title="View Vulnerabilities"
                        >
                          <AlertTriangle className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No dependencies found"
              loading={depsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'vulnerabilities' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search vulnerabilities... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search vulnerabilities" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchVulns()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Vulnerabilities Table */}
          <div className="card">
            <DataTable
              columns={VULN_COLUMNS}
              data={filteredVulns}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'cvss':
                    return <span className="text-right font-mono">{row.cvss || 'N/A'}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/supply-chain/vulnerabilities/${row.id}`)}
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
              emptyMessage="No vulnerabilities found"
              loading={vulnsLoading}
            />
          </div>
        </>
      )}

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
              <button className="btn-primary" onClick={() => navigate('/supply-chain/policies/new')}>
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
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'status':
                    return (
                      <span className={`badge ${row.status === 'enabled' ? 'bg-green-500/20 text-green-300 border-green-500/30' : 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/supply-chain/policies/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="Edit"
                        >
                          <Edit className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => deletePolicy(row.id)}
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
    </div>
  );
}

export default SupplyChain;