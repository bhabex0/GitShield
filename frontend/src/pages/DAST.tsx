import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Globe, Zap, Shield, Terminal, Play, Pause, Square as Stop, Trash2 as Trash2Icon} from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const SCAN_COLUMNS = [
  { key: 'id', header: 'Scan ID', width: '100px' },
  { key: 'target', header: 'Target', minWidth: '250px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'type', header: 'Type', width: '120px' },
  { key: 'started_at', header: 'Started', width: '160px', align: 'right' },
  { key: 'completed_at', header: 'Completed', width: '160px', align: 'right' },
  { key: 'duration', header: 'Duration', width: '100px', align: 'right' },
  { key: 'vulnerabilities', header: 'Vulns', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const FINDING_COLUMNS = [
  { key: 'id', header: 'ID', width: '100px' },
  { key: 'scan_id', header: 'Scan', width: '120px' },
  { key: 'url', header: 'URL', minWidth: '300px' },
  { key: 'parameter', header: 'Parameter', width: '140px' },
  { key: 'method', header: 'Method', width: '100px' },
  { key: 'vulnerability', header: 'Vulnerability', minWidth: '200px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'confidence', header: 'Confidence', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const STATUS_COLORS = {
  pending: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  running: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  completed: 'bg-green-500/20 text-green-300 border-green-500/30',
  failed: 'bg-red-500/20 text-red-300 border-red-500/30',
  cancelled: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function DAST() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'scans' | 'findings' | 'config'>('scans');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    type: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'started_at', direction: 'desc' });

  const { data: scansData, isLoading: scansLoading, error: scansError, refetch: refetchScans } = useQuery({
    queryKey: ['dast-scans', search, filters],
    queryFn: () => api.get('/dast/scans', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: findingsData, isLoading: findingsLoading, error: findingsError, refetch: refetchFindings } = useQuery({
    queryKey: ['dast-findings', search, filters],
    queryFn: () => api.get('/dast/findings', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: configData } = useQuery({
    queryKey: ['dast-config'],
    queryFn: () => api.get('/dast/config'),
    refetchInterval: 60000,
  });

  const startScan = useMutation({
    mutationFn: (data: any) => api.post('/dast/scans', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['dast-scans'] });
      queryClient.invalidateQueries({ queryKey: ['dast-findings'] });
      toast.success('DAST scan started');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to start scan'),
  });

  const stopScan = useMutation({
    mutationFn: (id: string) => api.post(`/dast/scans/${id}/stop`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['dast-scans'] });
      toast.success('Scan stopped');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to stop scan'),
  });

  const filteredScans = useMemo(() => {
    if (!scansData?.data) return [];
    let results = scansData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(s =>
        s.id?.toLowerCase().includes(s) ||
        s.target?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [scansData, search]);

  const filteredFindings = useMemo(() => {
    if (!findingsData?.data) return [];
    let results = findingsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(f =>
        f.id?.toLowerCase().includes(s) ||
        f.scan_id?.toLowerCase().includes(s) ||
        f.url?.toLowerCase().includes(s) ||
        f.vulnerability?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [findingsData, search]);

  if (activeTab === 'scans' && scansError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load scans</h3>
        <p className="text-dark-muted mb-4">{scansError.message}</p>
        <button onClick={() => refetchScans()} className="btn-primary">Retry</button>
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

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Dynamic Application Security Testing (DAST)</h1>
          <p className="page-subtitle">Automated security scanning for running web applications</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchScans()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
          <button className="btn-primary" onClick={() => navigate('/dast/scans/new')}>
            <Plus className="w-4 h-4 mr-2" />
            New Scan
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Scans</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Globe className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Running</p>
              <p className="text-2xl font-bold text-blue-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Play className="w-6 h-6 text-blue-400" />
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
              <p className="text-sm text-dark-muted">Vulnerabilities</p>
              <p className="text-2xl font-bold text-red-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-red-500/20">
              <AlertTriangle className="w-6 h-6 text-red-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('scans')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'scans' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Globe className="w-4 h-4 mr-2 inline" />
          Scans
        </button>
        <button
          onClick={() => setActiveTab('findings')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'findings' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <AlertTriangle className="w-4 h-4 mr-2 inline" />
          Findings
        </button>
        <button
          onClick={() => setActiveTab('config')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'config' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Shield className="w-4 h-4 mr-2 inline" />
          Configuration
        </button>
      </div>

      {activeTab === 'scans' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search scans... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search scans" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchScans()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Scans Table */}
          <div className="card">
            <DataTable
              columns={SCAN_COLUMNS}
              data={filteredScans}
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
                  case 'type':
                    return <span className="text-sm text-dark-muted">{row.type}</span>;
                  case 'started_at':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.started_at)}</span>;
                  case 'completed_at':
                    return row.completed_at ? <span className="text-right text-dark-muted">{formatRelativeTime(row.completed_at)}</span> : <span className="text-right text-dark-muted">-</span>;
                  case 'duration':
                    return <span className="text-right font-mono">{row.duration ? `${row.duration}s` : '-'}</span>;
                  case 'vulnerabilities':
                    const vulnCount = row.vulnerabilities || 0;
                    if (vulnCount === 0) return <span className="text-green-400">0</span>;
                    return <span className="text-red-400 font-medium">{vulnCount}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/dast/scans/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        {row.status === 'running' && (
                          <button
                            onClick={() => stopScan.mutate(row.id)}
                            className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                            title="Stop Scan"
                          >
                            <Stop className="w-4 h-4" />
                          </button>
                        )}
                        <button
                          onClick={() => navigate(`/dast/scans/${row.id}/findings`)}
                          className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                          title="View Findings"
                        >
                          <AlertTriangle className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/dast/scans/${row.id}/report`)}
                          className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                          title="Download Report"
                        >
                          <Download className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No scans found"
              loading={scansLoading}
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
                  case 'method':
                    return <span className={`badge ${row.method === 'POST' ? 'bg-green-500/20 text-green-300 border-green-500/30' : row.method === 'GET' ? 'bg-blue-500/20 text-blue-300 border-blue-500/30' : 'bg-gray-500/20 text-gray-400'}`}>
                      {row.method}
                    </span>;
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'confidence':
                    return <span className="text-right font-mono">{row.confidence}%</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/dast/findings/${row.id}`)}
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

      {activeTab === 'config' && (
        <div className="space-y-6">
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5" />
              DAST Configuration
            </h3>
            <div className="space-y-4">
              <label className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Enable DAST Scanning</p>
                  <p className="text-sm text-dark-muted">Enable automated DAST scanning for applications</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </label>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Authenticate Scans</p>
                  <p className="text-sm text-dark-muted">Use authentication for authenticated scanning</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Scan Rate Limit</p>
                  <p className="text-sm text-dark-muted">Requests per second</p>
                </div>
                <input type="number" defaultValue={10} className="input w-24" aria-label="Maximum crawl depth" />
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Max Scan Duration</p>
                  <p className="text-sm text-dark-muted">Maximum time in minutes</p>
                </div>
                <input type="number" defaultValue={60} className="input w-24" aria-label="Request timeout in seconds" />
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Follow Redirects</p>
                  <p className="text-sm text-dark-muted">Follow HTTP redirects during scanning</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Scan Subdomains</p>
                  <p className="text-sm text-dark-muted">Include subdomains in scan scope</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default DAST;