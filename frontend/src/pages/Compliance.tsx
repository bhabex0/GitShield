import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, FileText, Shield, FileCheck } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const FRAMEWORK_COLUMNS = [
  { key: 'name', header: 'Framework', minWidth: '160px' },
  { key: 'version', header: 'Version', width: '120px' },
  { key: 'status', header: 'Status', width: '140px' },
  { key: 'score', header: 'Score', width: '100px', align: 'right' },
  { key: 'controls_passed', header: 'Passed', width: '100px', align: 'right' },
  { key: 'controls_failed', header: 'Failed', width: '100px', align: 'right' },
  { key: 'last_assessed', header: 'Last Assessed', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const CONTROL_COLUMNS = [
  { key: 'control_id', header: 'Control ID', width: '140px' },
  { key: 'title', header: 'Title', minWidth: '250px' },
  { key: 'framework', header: 'Framework', width: '140px' },
  { key: 'status', header: 'Status', width: '140px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'evidence', header: 'Evidence', width: '120px' },
  { key: 'last_tested', header: 'Last Tested', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const STATUS_COLORS = {
  compliant: 'bg-green-500/20 text-green-300 border-green-500/30',
  non_compliant: 'bg-red-500/20 text-red-300 border-red-500/30',
  partial: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  not_applicable: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  pending: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function Compliance() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'frameworks' | 'controls'>('frameworks');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    framework: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'name', direction: 'asc' });

  const { data: frameworksData, isLoading: frameworksLoading, error: frameworksError, refetch: refetchFrameworks } = useQuery({
    queryKey: ['compliance-frameworks', search, filters],
    queryFn: () => api.get('/compliance/frameworks', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: controlsData, isLoading: controlsLoading, error: controlsError, refetch: refetchControls } = useQuery({
    queryKey: ['compliance-controls', search, filters],
    queryFn: () => api.get('/compliance/controls', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const assessControl = useMutation({
    mutationFn: (controlId: string) => api.post(`/compliance/controls/${controlId}/assess`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['compliance-controls'] });
      toast.success('Assessment triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger assessment'),
  });

  const assessFramework = useMutation({
    mutationFn: (framework: string) => api.post(`/compliance/frameworks/${framework}/assess`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['compliance-frameworks'] });
      queryClient.invalidateQueries({ queryKey: ['compliance-controls'] });
      toast.success('Framework assessment triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger assessment'),
  });

  const exportReport = useMutation({
    mutationFn: ({ framework, format }: { framework: string; format: string }) => api.get('/compliance/report', { params: { framework, format }, responseType: 'blob' }),
    onSuccess: (blob, variables) => {
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `compliance-report-${variables.framework}.${variables.format}`;
      a.click();
      window.URL.revokeObjectURL(url);
      toast.success('Report downloaded');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to export report'),
  });

  const filteredFrameworks = useMemo(() => {
    if (!frameworksData?.data) return [];
    let results = frameworksData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(f =>
        f.name?.toLowerCase().includes(s) ||
        f.version?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [frameworksData, search]);

  const filteredControls = useMemo(() => {
    if (!controlsData?.data) return [];
    let results = controlsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(c =>
        c.control_id?.toLowerCase().includes(s) ||
        c.title?.toLowerCase().includes(s) ||
        c.framework?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [controlsData, search]);

  const getUniqueFrameworks = () => {
    if (!controlsData?.data) return [];
    const values = new Set(controlsData.data.map(c => c.framework).filter(Boolean));
    return Array.from(values).sort();
  };

  const handleAssess = (controlId: string) => {
    assessControl.mutate(controlId);
  };

  const handleExport = (framework: string, format: string) => {
    exportReport.mutate({ framework, format });
  };

  if (activeTab === 'frameworks' && frameworksError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load frameworks</h3>
        <p className="text-dark-muted mb-4">{frameworksError.message}</p>
        <button onClick={() => refetchFrameworks()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'controls' && controlsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load controls</h3>
        <p className="text-dark-muted mb-4">{controlsError.message}</p>
        <button onClick={() => refetchControls()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Compliance</h1>
          <p className="page-subtitle">Monitor and manage compliance posture across frameworks</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchFrameworks()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('frameworks')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'frameworks' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Shield className="w-4 h-4 mr-2 inline" />
          Frameworks
        </button>
        <button
          onClick={() => setActiveTab('controls')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'controls' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <FileCheck className="w-4 h-4 mr-2 inline" />
          Controls
        </button>
      </div>

      {activeTab === 'frameworks' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search frameworks... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search frameworks" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchFrameworks()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Frameworks Table */}
          <div className="card">
            <DataTable
              columns={FRAMEWORK_COLUMNS}
              data={filteredFrameworks}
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
                  case 'score':
                    return (
                      <span className={`text-right font-mono font-medium ${row.score >= 80 ? 'text-green-400' : row.score >= 50 ? 'text-yellow-400' : 'text-red-400'}`}>
                        {row.score}%
                      </span>
                    );
                  case 'last_assessed':
                    return row.last_assessed ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_assessed)}</span> : <span className="text-right text-dark-muted">Never</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => assessFramework(row.id)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="Assess"
                        >
                          <CheckCircle className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => handleExport(row.name, 'pdf')}
                          className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                          title="Export PDF"
                        >
                          <FileText className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => handleExport(row.name, 'json')}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="Export JSON"
                        >
                          <Download className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No frameworks found"
              loading={frameworksLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'controls' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search controls... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search controls" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchControls()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Controls Table */}
          <div className="card">
            <DataTable
              columns={CONTROL_COLUMNS}
              data={filteredControls}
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
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'last_tested':
                    return row.last_tested ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_tested)}</span> : <span className="text-right text-dark-muted">Never</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => handleAssess(row.control_id)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="Assess"
                        >
                          <Shield className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/compliance/controls/${row.control_id}`)}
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
              emptyMessage="No controls found"
              loading={controlsLoading}
            />
          </div>
        </>
      )}
    </div>
  );
}

export default Compliance;