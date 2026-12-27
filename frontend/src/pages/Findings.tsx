import { useState, useMemo } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Search, Filter, ChevronDown, AlertCircle, AlertTriangle, CheckCircle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw } from 'lucide-react';
import { formatRelativeTime, formatSeverity, SEVERITY_ORDER } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';

const COLUMNS = [
  { key: 'severity', header: 'Severity', width: '100px' },
  { key: 'rule_name', header: 'Rule', minWidth: '200px' },
  { key: 'category', header: 'Category', width: '140px' },
  { key: 'file_path', header: 'File', minWidth: '200px' },
  { key: 'line_number', header: 'Line', width: '80px', align: 'right' },
  { key: 'repo', header: 'Repository', minWidth: '160px' },
  { key: 'scanner', header: 'Scanner', width: '120px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'first_seen_at', header: 'First Seen', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '60px' },
];

const STATUS_COLORS = {
  new: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  triaged: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  investigating: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  remediated: 'bg-green-500/20 text-green-300 border-green-500/30',
  false_positive: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  risk_accepted: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
};

export function Findings() {
  const queryClient = useQueryClient();
  const [filters, setFilters] = useState({
    search: '',
    severity: [] as string[],
    category: [] as string[],
    status: [] as string[],
    scanner: [] as string[],
    repo: [] as string[],
    dateFrom: '',
    dateTo: '',
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'first_seen_at', direction: 'desc' });
  const [selectedRows, setSelectedRows] = useState<Set<string>>(new Set());
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [bulkActionOpen, setBulkActionOpen] = useState(false);

  const { data: findingsData, isLoading, error, refetch } = useQuery({
    queryKey: ['findings', filters],
    queryFn: () => api.get('/findings', { params: { ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => api.patch(`/findings/${id}`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      toast.success('Finding updated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to update finding'),
  });

  const bulkUpdateMutation = useMutation({
    mutationFn: ({ ids, data }: { ids: string[]; data: any }) => api.post('/findings/bulk', { ids, data }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      setSelectedRows(new Set());
      setBulkActionOpen(false);
      toast.success('Bulk update successful');
    },
    onError: (error: any) => toast.error(error.message || 'Bulk update failed'),
  });

  const filteredFindings = useMemo(() => {
    if (!findingsData?.data) return [];
    
    let results = findingsData.data;
    
    if (filters.search) {
      const search = filters.search.toLowerCase();
      results = results.filter(f => 
        f.rule_name?.toLowerCase().includes(search) ||
        f.file_path?.toLowerCase().includes(search) ||
        f.repo?.toLowerCase().includes(search) ||
        f.rule_id?.toLowerCase().includes(search)
      );
    }
    
    if (filters.severity.length) {
      results = results.filter(f => filters.severity.includes(f.severity));
    }
    if (filters.category.length) {
      results = results.filter(f => filters.category.includes(f.category));
    }
    if (filters.status.length) {
      results = results.filter(f => filters.status.includes(f.status));
    }
    if (filters.scanner.length) {
      results = results.filter(f => filters.scanner.includes(f.scanner));
    }
    if (filters.repo.length) {
      results = results.filter(f => filters.repo.includes(f.repo));
    }
    if (filters.dateFrom) {
      results = results.filter(f => f.first_seen_at >= filters.dateFrom);
    }
    if (filters.dateTo) {
      results = results.filter(f => f.first_seen_at <= filters.dateTo);
    }
    
    // Sort
    results.sort((a, b) => {
      const aVal = a[sortConfig.key];
      const bVal = b[sortConfig.key];
      if (aVal < bVal) return sortConfig.direction === 'asc' ? -1 : 1;
      if (aVal > bVal) return sortConfig.direction === 'asc' ? 1 : -1;
      return 0;
    });
    
    return results;
  }, [findingsData, filters, sortConfig]);

  const handleSort = (key: string) => {
    setSortConfig(prev => ({
      key,
      direction: prev.key === key && prev.direction === 'asc' ? 'desc' : 'asc',
    }));
  };

  const handleRowSelect = (id: string, selected: boolean) => {
    setSelectedRows(prev => {
      const next = new Set(prev);
      if (selected) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const handleSelectAll = (selected: boolean) => {
    if (selected) {
      setSelectedRows(new Set(filteredFindings.map(f => f.id)));
    } else {
      setSelectedRows(new Set());
    }
  };

  const handleBulkAction = (action: string) => {
    const ids = Array.from(selectedRows);
    if (ids.length === 0) return;
    
    const statusMap: Record<string, string> = {
      triage: 'triaged',
      investigate: 'investigating',
      remediate: 'remediated',
      false_positive: 'false_positive',
      risk_accepted: 'risk_accepted',
    };
    
    if (action === 'delete') {
      if (confirm(`Delete ${ids.length} findings?`)) {
        // TODO: implement bulk delete
      }
    } else if (statusMap[action]) {
      bulkUpdateMutation.mutate({ ids, data: { status: statusMap[action] } });
    }
  };

  const getUniqueValues = (key: string) => {
    if (!findingsData?.data) return [];
    const values = new Set(findingsData.data.map(f => f[key]).filter(Boolean));
    return Array.from(values).sort();
  };

  if (error) {
    return (
      <div className="card p-6 text-center">
        <AlertCircle className="w-12 h-12 text-red-400 mx-auto mb-4" />
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load findings</h3>
        <p className="text-dark-muted mb-4">{error.message}</p>
        <button onClick={() => refetch()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
        <div className="flex-1">
          <div className="relative max-w-md">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
            <input
              type="search"
              placeholder="Search findings... (⌘K)"
              value={filters.search}
              onChange={e => setFilters(prev => ({ ...prev, search: e.target.value }))}
              className="input pl-10 w-full" aria-label="Search findings" />
            <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
          </div>
          
          <div className="hidden lg:flex items-center gap-2">
            <button
              onClick={() => setFiltersOpen(!filtersOpen)}
              className={`btn-secondary ${filtersOpen ? 'bg-primary-500/10 border-primary-500/20' : ''}`}
            >
              <Filter className="w-4 h-4 mr-2" />
              Filters
              {Object.values(filters).some(v => Array.isArray(v) ? v.length > 0 : v) && (
                <span className="ml-1 px-1.5 py-0.5 text-xs bg-primary-500/20 text-primary-400 rounded">
                  {Object.values(filters).reduce((sum, v) => sum + (Array.isArray(v) ? v.length : v ? 1 : 0), 0)}
                </span>
              )}
            </button>
            
            <div className="flex items-center gap-2">
              <button className="btn-secondary" onClick={() => setSelectedRows(new Set())} disabled={selectedRows.size === 0}>
                Clear Selection
              </button>
              <button className="btn-secondary" onClick={() => setBulkActionOpen(true)} disabled={selectedRows.size === 0}>
                Bulk Actions ({selectedRows.size})
              </button>
              <button className="btn-secondary" onClick={() => refetch()} aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        {/* Filters Panel */}
        {filtersOpen && (
          <div className="lg:hidden fixed inset-0 z-50 bg-black/50 flex items-end">
            <div className="w-full bg-dark-card rounded-t-2xl p-6 max-h-[80vh] overflow-y-auto animate-slide-up">
              <div className="flex items-center justify-between mb-6">
                <h3 className="text-lg font-semibold">Filters</h3>
                <button onClick={() => setFiltersOpen(false)} className="p-2 rounded-lg hover:bg-dark-border" aria-label="Close" title="Close">
                  <X className="w-5 h-5" />
                </button>
              </div>
              <FilterPanel filters={filters} setFilters={setFilters} getUniqueValues={getUniqueValues} />
              <button className="btn-primary w-full mt-4" onClick={() => setFiltersOpen(false)}>Apply Filters</button>
            </div>
          </div>
        )}

        {/* Bulk Action Modal */}
        {bulkActionOpen && selectedRows.size > 0 && (
          <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
            <div className="bg-dark-card rounded-xl p-6 max-w-md w-full animate-slide-up">
              <h3 className="text-lg font-semibold mb-4">Bulk Actions ({selectedRows.size} selected)</h3>
              <div className="space-y-2">
                {[
                  { id: 'triage', label: 'Mark as Triaged', icon: AlertTriangle },
                  { id: 'investigate', label: 'Mark as Investigating', icon: AlertCircle },
                  { id: 'remediate', label: 'Mark as Remediated', icon: CheckCircle },
                  { id: 'false_positive', label: 'Mark as False Positive', icon: X },
                  { id: 'risk_accepted', label: 'Risk Accepted', icon: Flag },
                  { id: 'delete', label: 'Delete', icon: Trash2, danger: true },
                ].map(action => (
                  <button
                    key={action.id}
                    onClick={() => handleBulkAction(action.id)}
                    className={`w-full flex items-center gap-3 p-3 rounded-lg text-left ${action.danger ? 'text-red-400 hover:bg-red-500/10' : 'hover:bg-dark-border'}`}
                  >
                    <action.icon className="w-5 h-5" />
                    <span>{action.label}</span>
                  </button>
                ))}
              </div>
              <button onClick={() => setBulkActionOpen(false)} className="btn-secondary w-full mt-4">Cancel</button>
            </div>
          </div>
        )}
      </div>

      {/* Findings Table */}
      <div className="flex-1 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-64">
            <LoadingSpinner size="lg" />
          </div>
        ) : (
          <DataTable
            columns={COLUMNS}
            data={filteredFindings}
            sortConfig={sortConfig}
            onSort={handleSort}
            selectedRows={selectedRows}
            onRowSelect={handleRowSelect}
            onSelectAll={handleSelectAll}
            renderCell={(column, row) => {
              switch (column.key) {
                case 'severity':
                  return (
                    <span className={`badge badge-${formatSeverity(row.severity).toLowerCase()}`}>
                      {formatSeverity(row.severity)}
                    </span>
                  );
                case 'status':
                  return (
                    <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                      {row.status.replace('_', ' ')}
                    </span>
                  );
                case 'line_number':
                  return <span className="text-right text-dark-muted">{row.line_number}</span>;
                case 'first_seen_at':
                  return <span className="text-right text-dark-muted">{formatRelativeTime(row.first_seen_at)}</span>;
                case 'actions':
                  return (
                    <div className="flex items-center justify-end gap-1">
                      <button className="p-1.5 rounded hover:bg-dark-border transition-colors" title="View">
                        <Eye className="w-4 h-4 text-dark-muted" />
                      </button>
                      <button className="p-1.5 rounded hover:bg-dark-border transition-colors" title="Edit">
                        <Edit className="w-4 h-4 text-dark-muted" />
                      </button>
                      <div className="relative">
                        <button className="p-1.5 rounded hover:bg-dark-border transition-colors" title="More">
                          <MoreVertical className="w-4 h-4 text-dark-muted" />
                        </button>
                        <div className="dropdown">
                          <button className="dropdown-item" onClick={() => handleBulkAction('triage')}>Triage</button>
                          <button className="dropdown-item" onClick={() => handleBulkAction('investigate')}>Investigate</button>
                          <button className="dropdown-item" onClick={() => handleBulkAction('remediate')}>Remediate</button>
                          <button className="dropdown-item" onClick={() => handleBulkAction('false_positive')}>False Positive</button>
                          <button className="dropdown-item" onClick={() => handleBulkAction('risk_accepted')}>Risk Accepted</button>
                          <div className="dropdown-divider" />
                          <button className="dropdown-item text-red-400" onClick={() => handleBulkAction('delete')}>Delete</button>
                        </div>
                      </div>
                    </div>
                  );
                default:
                  return <span>{row[column.key]}</span>;
              }
            }}
            emptyMessage="No findings match your filters"
            loading={isLoading}
          />
        )}
      </div>
    </div>
  );
}

function FilterPanel({ filters, setFilters, getUniqueValues }: any) {
  const filterConfigs = [
    { key: 'severity', label: 'Severity', options: SEVERITY_ORDER },
    { key: 'category', label: 'Category', options: getUniqueValues('category') },
    { key: 'status', label: 'Status', options: ['new', 'triaged', 'investigating', 'remediated', 'false_positive', 'risk_accepted'] },
    { key: 'scanner', label: 'Scanner', options: getUniqueValues('scanner') },
    { key: 'repo', label: 'Repository', options: getUniqueValues('repo') },
  ];

  return (
    <div className="space-y-6">
      {filterConfigs.map(({ key, label, options }) => (
        <div key={key}>
          <label className="block text-sm font-medium text-dark-text mb-2">{label}</label>
          <div className="flex flex-wrap gap-2">
            {options.map(opt => (
              <label key={`${key}-${opt}`} className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={filters[key].includes(opt)}
                  onChange={e => setFilters(prev => ({
                    ...prev,
                    [key]: e.target.checked
                      ? [...prev[key], opt]
                      : prev[key].filter(v => v !== opt)
                  }))}
                  className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                />
                <span className="text-sm text-dark-text">{opt}</span>
              </label>
            ))}
          </div>
        </div>
      ))}
      <div className="pt-4 border-t border-dark-border">
        <label className="block text-sm font-medium text-dark-text mb-2">Date Range</label>
        <div className="grid grid-cols-2 gap-3">
          <input
            type="date"
            value={filters.dateFrom}
            onChange={e => setFilters(prev => ({ ...prev, dateFrom: e.target.value }))}
            className="input"
            placeholder="From" aria-label="From date" />
          <input
            type="date"
            value={filters.dateTo}
            onChange={e => setFilters(prev => ({ ...prev, dateTo: e.target.value }))}
            className="input"
            placeholder="To" aria-label="To date" />
        </div>
      </div>
    </div>
  );
}

export default Findings;