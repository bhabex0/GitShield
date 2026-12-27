import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, BarChart2, Layers, Shield, Target, Layers as LayersIcon, Box } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const APP_COLUMNS = [
  { key: 'name', header: 'Application', minWidth: '200px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'language', header: 'Language', width: '120px' },
  { key: 'criticality', header: 'Criticality', width: '120px' },
  { key: 'risk_score', header: 'Risk', width: '100px', align: 'right' },
  { key: 'findings', header: 'Findings', width: '100px', align: 'right' },
  { key: 'last_scan', header: 'Last Scan', width: '160px', align: 'right' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'actions', header: '', width: '100px' },
];

const FINDING_COLUMNS = [
  { key: 'id', header: 'ID', width: '100px' },
  { key: 'application', header: 'Application', minWidth: '200px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'rule', header: 'Rule', minWidth: '200px' },
  { key: 'file', header: 'File', minWidth: '200px' },
  { key: 'line', header: 'Line', width: '80px', align: 'right' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'detected_at', header: 'Detected', width: '160px', align: 'right' },
];

const COMPONENT_COLUMNS = [
  { key: 'name', header: 'Component', minWidth: '200px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'version', header: 'Version', width: '120px' },
  { key: 'vulnerabilities', header: 'Vulns', width: '100px', align: 'right' },
  { key: 'license', header: 'License', width: '140px' },
  { key: 'source', header: 'Source', width: '140px' },
  { key: 'actions', header: '', width: '100px' },
];

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function ASPM() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'apps' | 'findings' | 'components' | 'risk'>('apps');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    type: [] as string[],
    criticality: [] as string[],
    status: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'risk_score', direction: 'desc' });

  const { data: appsData, isLoading: appsLoading, error: appsError, refetch: refetchApps } = useQuery({
    queryKey: ['aspm-apps', search, filters],
    queryFn: () => api.get('/aspm/applications', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: findingsData, isLoading: findingsLoading, error: findingsError, refetch: refetchFindings } = useQuery({
    queryKey: ['aspm-findings', search, filters],
    queryFn: () => api.get('/aspm/findings', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: componentsData, isLoading: componentsLoading, error: componentsError, refetch: refetchComponents } = useQuery({
    queryKey: ['aspm-components', search, filters],
    queryFn: () => api.get('/aspm/components', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: riskData } = useQuery({
    queryKey: ['aspm-risk'],
    queryFn: () => api.get('/aspm/risk'),
    refetchInterval: 60000,
  });

  const scanApp = useMutation({
    mutationFn: (id: string) => api.post(`/aspm/applications/${id}/scan`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['aspm-apps'] });
      queryClient.invalidateQueries({ queryKey: ['aspm-findings'] });
      toast.success('Application scan triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger scan'),
  });

  const filteredApps = useMemo(() => {
    if (!appsData?.data) return [];
    let results = appsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(a =>
        a.name?.toLowerCase().includes(s) ||
        a.type?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [appsData, search]);

  const filteredFindings = useMemo(() => {
    if (!findingsData?.data) return [];
    let results = findingsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(f =>
        f.id?.toLowerCase().includes(s) ||
        f.application?.toLowerCase().includes(s) ||
        f.rule?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [findingsData, search]);

  const filteredComponents = useMemo(() => {
    if (!componentsData?.data) return [];
    let results = componentsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(c =>
        c.name?.toLowerCase().includes(s) ||
        c.type?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [componentsData, search]);

  if (activeTab === 'apps' && appsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load applications</h3>
        <p className="text-dark-muted mb-4">{appsError.message}</p>
        <button onClick={() => refetchApps()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'findings' && findingsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load findings</h3>
        <p className="text-dark-muted mb-4">{findingsError.message}</p>
        <button onClick={() => refetchFindings()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'components' && componentsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load components</h3>
        <p className="text-dark-muted mb-4">{componentsError.message}</p>
        <button onClick={() => refetchComponents()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Application Security Posture Management (ASPM)</h1>
          <p className="page-subtitle">Unified view of application security posture across your portfolio</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchApps()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Applications</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <LayersIcon className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Critical Risk Apps</p>
              <p className="text-2xl font-bold text-red-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-red-500/20">
              <AlertTriangle className="w-6 h-6 text-red-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Open Findings</p>
              <p className="text-2xl font-bold text-yellow-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-yellow-500/20">
              <AlertTriangle className="w-6 h-6 text-yellow-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Components</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-purple-500/20">
              <Box className="w-6 h-6 text-purple-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('apps')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'apps' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <LayersIcon className="w-4 h-4 mr-2 inline" />
          Applications
        </button>
        <button
          onClick={() => setActiveTab('findings')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'findings' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <AlertTriangle className="w-4 h-4 mr-2 inline" />
          Findings
        </button>
        <button
          onClick={() => setActiveTab('components')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'components' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Box className="w-4 h-4 mr-2 inline" />
          Components
        </button>
        <button
          onClick={() => setActiveTab('risk')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'risk' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Target className="w-4 h-4 mr-2 inline" />
          Risk View
        </button>
      </div>

      {activeTab === 'apps' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search applications... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search applications" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => navigate('/aspm/applications/new')} className="btn-primary">
                <Plus className="w-4 h-4 mr-2" />
                Add Application
              </button>
              <button onClick={() => refetchApps()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Applications Table */}
          <div className="card">
            <DataTable
              columns={APP_COLUMNS}
              data={filteredApps}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return <span className="text-sm text-dark-muted">{row.type}</span>;
                  case 'language':
                    return <span className="text-sm text-dark-muted">{row.language}</span>;
                  case 'criticality':
                    return (
                      <span className={`badge ${row.criticality === 'critical' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.criticality === 'high' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.criticality === 'medium' ? 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30' : 'bg-green-500/20 text-green-300 border-green-500/30'}`}>
                        {row.criticality}
                      </span>
                    );
                  case 'risk_score':
                    return (
                      <span className={`font-mono font-medium ${row.risk_score >= 80 ? 'text-red-400' : row.risk_score >= 50 ? 'text-yellow-400' : 'text-green-400'}`}>
                        {row.risk_score}
                      </span>
                    );
                  case 'findings':
                    return <span className="text-right font-medium">{row.findings}</span>;
                  case 'last_scan':
                    return row.last_scan ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_scan)}</span> : <span className="text-right text-dark-muted">Never</span>;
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
                          onClick={() => navigate(`/aspm/applications/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => scanApp.mutate(row.id)}
                          disabled={scanApp.isPending}
                          className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                          title="Scan"
                        >
                          <span className="w-4 h-4">▶</span>
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No applications found"
              loading={appsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'findings' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search findings... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search findings" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchFindings()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Findings Table */}
          <div className="card">
            <DataTable
              columns={FINDING_COLUMNS}
              data={filteredFindings}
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
                      <span className={`badge ${row.status === 'open' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.status === 'fixed' ? 'bg-green-500/20 text-green-300 border-green-500/30' : 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'line':
                    return <span className="text-right font-mono">{row.line}</span>;
                  case 'detected_at':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.detected_at)}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/aspm/findings/${row.id}`)}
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
              emptyMessage="No findings found"
              loading={findingsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'components' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search components... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search components" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchComponents()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Components Table */}
          <div className="card">
            <DataTable
              columns={COMPONENT_COLUMNS}
              data={filteredComponents}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return <span className="text-sm text-dark-muted">{row.type}</span>;
                  case 'vulnerabilities':
                    const vulnCount = row.vulnerabilities || 0;
                    if (vulnCount === 0) return <span className="text-green-400">0</span>;
                    return <span className="text-red-400 font-medium">{vulnCount}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/aspm/components/${row.id}`)}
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
              emptyMessage="No components found"
              loading={componentsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'risk' && (
        <div className="space-y-6">
          {/* Risk Overview */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="card p-4 border-l-4 border-red-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Critical Risk</p>
                  <p className="text-3xl font-bold text-red-400">0</p>
                </div>
                <div className="p-3 rounded-xl bg-red-500/20">
                  <AlertTriangle className="w-6 h-6 text-red-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-red-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">High Risk</p>
                  <p className="text-3xl font-bold text-red-400">0</p>
                </div>
                <div className="p-3 rounded-xl bg-red-500/20">
                  <AlertTriangle className="w-6 h-6 text-red-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-yellow-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Medium Risk</p>
                  <p className="text-3xl font-bold text-yellow-400">0</p>
                </div>
                <div className="p-3 rounded-xl bg-yellow-500/20">
                  <AlertTriangle className="w-6 h-6 text-yellow-400" />
                </div>
              </div>
            </div>
            <div className="card p-4 border-l-4 border-green-500">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-dark-muted">Low Risk</p>
                  <p className="text-3xl font-bold text-green-400">0</p>
                </div>
                <div className="p-3 rounded-xl bg-green-500/20">
                  <CheckCircle className="w-6 h-6 text-green-400" />
                </div>
              </div>
            </div>
          </div>

          {/* Risk Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="card p-6">
              <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                <BarChart2 className="w-5 h-5" />
                Risk by Category
              </h3>
              <div className="space-y-4">
                {[
                  { label: 'Secrets', value: 0, color: 'text-red-400' },
                  { label: 'Vulnerabilities', value: 0, color: 'text-orange-400' },
                  { label: 'Misconfigurations', value: 0, color: 'text-yellow-400' },
                  { label: 'Code Quality', value: 0, color: 'text-blue-400' },
                  { label: 'License Issues', value: 0, color: 'text-purple-400' },
                ].map(item => (
                  <div key={item.label} className="flex items-center justify-between">
                    <span className="text-dark-text">{item.label}</span>
                    <div className="flex items-center gap-2">
                      <div className="w-40 h-2 bg-dark-border rounded-full overflow-hidden">
                        <div className="h-full bg-gradient-to-r from-red-500 to-orange-500" style={{ width: '0%' }}></div>
                      </div>
                      <span className={`text-sm font-mono ${item.color}`}>{item.value}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="card p-6">
              <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                <Target className="w-5 h-5" />
                Risk Trend
              </h3>
              <div className="h-64 flex items-end justify-around gap-4">
                {[
                  { label: 'Mon', value: 0 },
                  { label: 'Tue', value: 0 },
                  { label: 'Wed', value: 0 },
                  { label: 'Thu', value: 0 },
                  { label: 'Fri', value: 0 },
                  { label: 'Sat', value: 0 },
                  { label: 'Sun', value: 0 },
                ].map(day => (
                  <div key={day.label} className="flex flex-col items-center flex-1">
                    <div className="w-full h-32 bg-gradient-to-t from-red-500 to-orange-500 rounded-t" style={{ height: '0%' }}></div>
                    <span className="text-xs text-dark-muted mt-2">{day.label}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default ASPM;