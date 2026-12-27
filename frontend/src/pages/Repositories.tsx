import { useState, useMemo } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Link as LinkIcon, GitBranch } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';

const COLUMNS = [
  { key: 'name', header: 'Name', minWidth: '200px' },
  { key: 'full_name', header: 'Full Name', minWidth: '250px' },
  { key: 'owner', header: 'Owner', width: '140px' },
  { key: 'private', header: 'Visibility', width: '120px' },
  { key: 'default_branch', header: 'Default Branch', width: '140px' },
  { key: 'last_scan', header: 'Last Scan', width: '160px', align: 'right' },
  { key: 'scan_status', header: 'Scan Status', width: '120px' },
  { key: 'findings_count', header: 'Findings', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '80px' },
];

const STATUS_COLORS = {
  pending: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  scanning: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  completed: 'bg-green-500/20 text-green-300 border-green-500/30',
  failed: 'bg-red-500/20 text-red-300 border-red-500/30',
  never_scanned: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

export function Repositories() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    visibility: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'name', direction: 'asc' });

  const { data: reposData, isLoading, error, refetch } = useQuery({
    queryKey: ['repositories', search, filters],
    queryFn: () => api.get('/repositories', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const triggerScan = useMutation({
    mutationFn: (id: string) => api.post(`/repositories/${id}/scan`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repositories'] });
      toast.success('Scan triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger scan'),
  });

  const deleteRepo = useMutation({
    mutationFn: (id: string) => api.delete(`/repositories/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repositories'] });
      toast.success('Repository removed');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to remove repository'),
  });

  const filteredRepos = useMemo(() => {
    if (!reposData?.data) return [];
    let results = reposData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(r =>
        r.name?.toLowerCase().includes(s) ||
        r.full_name?.toLowerCase().includes(s) ||
        r.owner?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [reposData, search]);

  const handleScan = (id: string) => {
    triggerScan.mutate(id);
  };

  const handleDelete = (id: string) => {
    if (confirm('Are you sure you want to remove this repository from monitoring?')) {
      deleteRepo.mutate(id);
    }
  };

  if (error) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load repositories</h3>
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
              placeholder="Search repositories... (⌘K)"
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="input pl-10 w-full" aria-label="Search repositories" />
            <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button className="btn-primary" onClick={() => navigate('/repositories/add')}>
            <Plus className="w-4 h-4 mr-2" />
            Add Repository
          </button>
          <button onClick={() => refetch()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Repositories Table */}
      <div className="flex-1 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-64">
            <LoadingSpinner size="lg" />
          </div>
        ) : (
          <DataTable
            columns={COLUMNS}
            data={filteredRepos}
            sortConfig={sortConfig}
            onSort={() => {}}
            renderCell={(column, row) => {
              switch (column.key) {
                case 'private':
                  return (
                    <span className={`badge ${row.private ? 'bg-red-500/20 text-red-300 border-red-500/30' : 'bg-green-500/20 text-green-300 border-green-500/30'}`}>
                      {row.private ? 'Private' : 'Public'}
                    </span>
                  );
                case 'scan_status':
                  return (
                    <span className={`badge ${STATUS_COLORS[row.scan_status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                      {row.scan_status}
                    </span>
                  );
                case 'last_scan':
                  return row.last_scan ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_scan)}</span> : <span className="text-right text-dark-muted">Never</span>;
                case 'findings_count':
                  return <span className="text-right text-dark-text font-medium">{row.findings_count || 0}</span>;
                case 'actions':
                  return (
                    <div className="flex items-center justify-end gap-1">
                      <button
                        onClick={() => navigate(`/repositories/${row.id}`)}
                        className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                        title="View Details"
                      >
                        <LinkIcon className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => triggerScan.mutate(row.id)}
                        disabled={triggerScan.isPending}
                        className="p-1.5 rounded hover:bg-green-500/10 text-green-400 hover:text-green-300 transition-colors"
                        title="Trigger Scan"
                      >
                        <span className="w-4 h-4">▶</span>
                      </button>
                      <button
                        onClick={() => handleDelete(row.id)}
                        className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                        title="Remove Repository"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  );
                default:
                  return <span>{row[column.key]}</span>;
              }
            }}
            emptyMessage="No repositories found"
            loading={isLoading}
          />
        )}
      </div>
    </div>
  );
}

export default Repositories;