import { useQuery } from '@tanstack/react-query';
import {Plus, Search, Filter, ChevronDown, Clock, Play, Pause, Square as Stop, Trash2, Download, RefreshCw} from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';

const COLUMNS = [
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'repository', header: 'Repository', minWidth: '200px' },
  { key: 'branch', header: 'Branch', width: '140px' },
  { key: 'commit', header: 'Commit', width: '120px' },
  { key: 'triggered_by', header: 'Triggered By', width: '160px' },
  { key: 'started_at', header: 'Started', width: '160px', align: 'right' },
  { key: 'duration', header: 'Duration', width: '100px', align: 'right' },
  { key: 'findings_count', header: 'Findings', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '80px' },
];

export const STATUS_COLORS = {
  pending: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  running: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  completed: 'bg-green-500/20 text-green-300 border-green-500/30',
  failed: 'bg-red-500/20 text-red-300 border-red-500/30',
  cancelled: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

export function Scans() {
  const { data: scansData, isLoading, error, refetch } = useQuery({
    queryKey: ['scans'],
    queryFn: () => api.get('/scans', { params: { limit: 100, order: 'desc' } }),
    refetchInterval: 30000,
  });

  const triggerScan = async () => {
    try {
      await api.post('/scans/trigger', {});
      toast.success('Scan triggered successfully');
      refetch();
    } catch (error: any) {
      toast.error(error.message || 'Failed to trigger scan');
    }
  };

  const cancelScan = async (id: string) => {
    try {
      await api.post(`/scans/${id}/cancel`);
      toast.success('Scan cancelled');
      refetch();
    } catch (error: any) {
      toast.error(error.message || 'Failed to cancel scan');
    }
  };

  const deleteScan = async (id: string) => {
    if (!confirm('Are you sure you want to delete this scan record?')) return;
    try {
      await api.delete(`/scans/${id}`);
      toast.success('Scan deleted');
      refetch();
    } catch (error: any) {
      toast.error(error.message || 'Failed to delete scan');
    }
  };

  if (error) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load scans</h3>
        <p className="text-dark-muted mb-4">{error.message}</p>
        <button onClick={() => refetch()} className="btn-primary">Retry</button>
      </div>
    );
  }

  const scans = scansData?.data || [];
  const statusFilter = scansData?.status_filter || [];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 className="page-title">Scans</h1>
          <p className="page-subtitle">Manage and monitor security scans</p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={triggerScan} className="btn-primary" disabled={isLoading}>
            <Play className="w-4 h-4 mr-2" />
            Trigger Scan
          </button>
          <button onClick={() => refetch()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Scans</p>
              <p className="text-2xl font-bold text-dark-text">{scansData?.total || 0}</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <span className="w-6 h-6 text-blue-300">📊</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Running</p>
              <p className="text-2xl font-bold text-blue-400">
                {scans.filter(s => s.status === 'running').length}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <span className="w-6 h-6 text-blue-300">▶</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Completed</p>
              <p className="text-2xl font-bold text-green-400">
                {scans.filter(s => s.status === 'completed').length}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <span className="w-6 h-6 text-green-400">✓</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Failed</p>
              <p className="text-2xl font-bold text-red-400">
                {scans.filter(s => s.status === 'failed').length}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-red-500/20">
              <span className="w-6 h-6 text-red-300">✗</span>
            </div>
          </div>
        </div>
      </div>

      {/* Scans Table */}
      <div className="card">
        <DataTable
          columns={COLUMNS}
          data={scans}
          sortConfig={{ key: 'started_at', direction: 'desc' }}
          onSort={() => {}}
          renderCell={(column, row) => {
            switch (column.key) {
              case 'status':
                return (
                  <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                    {row.status}
                  </span>
                );
              case 'commit':
                return <span className="font-mono text-sm text-dark-text">{row.commit?.slice(0, 8)}</span>;
              case 'started_at':
                return <span className="text-right text-dark-muted">{formatRelativeTime(row.started_at)}</span>;
              case 'duration':
                return <span className="text-right text-dark-muted">{row.duration ? `${row.duration}s` : '-'}</span>;
              case 'findings_count':
                return <span className="text-right text-dark-text font-medium">{row.findings_count || 0}</span>;
              case 'actions':
                return (
                  <div className="flex items-center justify-end gap-1">
                    {row.status === 'running' && (
                      <button
                        onClick={() => cancelScan(row.id)}
                        className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                        title="Cancel scan"
                      >
                        <Stop className="w-4 h-4" />
                      </button>
                    )}
                    <button
                      onClick={() => deleteScan(row.id)}
                      className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                      title="Delete"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                    <button
                      onClick={() => window.open(`/api/scans/${row.id}/report`, '_blank')}
                      className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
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
          loading={isLoading}
        />
      </div>
    </div>
  );
}

export default Scans;