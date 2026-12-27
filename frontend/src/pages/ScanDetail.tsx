import { useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {ArrowLeft, Clock, CheckCircle, AlertCircle, AlertTriangle, X, Download, RefreshCw, Play, Pause, Square as Stop, Trash2} from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { STATUS_COLORS } from './Scans';

const FINDING_COLUMNS = [
  { key: 'severity', header: 'Severity', width: '100px' },
  { key: 'rule_name', header: 'Rule', minWidth: '200px' },
  { key: 'category', header: 'Category', width: '140px' },
  { key: 'file_path', header: 'File', minWidth: '200px' },
  { key: 'line_number', header: 'Line', width: '80px', align: 'right' },
  { key: 'repository', header: 'Repository', minWidth: '160px' },
  { key: 'scanner', header: 'Scanner', width: '120px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'first_seen_at', header: 'First Seen', width: '160px', align: 'right' },
];

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function ScanDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const { data: scan, isLoading, error, refetch } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => api.get(`/scans/${id}`),
    enabled: !!id,
    retry: 1,
  });

  const { data: findingsData, isLoading: findingsLoading } = useQuery({
    queryKey: ['scan-findings', id],
    queryFn: () => api.get(`/scans/${id}/findings`, { params: { limit: 1000 } }),
    enabled: !!id,
    refetchInterval: 30000,
  });

  const handleCancel = async () => {
    try {
      await api.post(`/scans/${id}/cancel`);
      toast.success('Scan cancelled');
      refetch();
    } catch (error: any) {
      toast.error(error.message || 'Failed to cancel scan');
    }
  };

  const handleDelete = async () => {
    if (!confirm('Are you sure you want to delete this scan?')) return;
    try {
      await api.delete(`/scans/${id}`);
      toast.success('Scan deleted');
      navigate('/scans');
    } catch (error: any) {
      toast.error(error.message || 'Failed to delete scan');
    }
  };

  const handleRetry = async () => {
    try {
      await api.post(`/scans/${id}/retry`);
      toast.success('Scan retry triggered');
      refetch();
    } catch (error: any) {
      toast.error(error.message || 'Failed to retry scan');
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="card p-6 text-center">
        <AlertCircle className="w-12 h-12 text-red-400 mx-auto mb-4" />
        <h3 className="text-lg font-medium text-dark-text mb-2">Scan not found</h3>
        <p className="text-dark-muted mb-4">The scan you're looking for doesn't exist or has been removed.</p>
        <Link to="/scans" className="btn-primary inline-flex">Back to Scans</Link>
      </div>
    );
  }

  const source = ((scan as any)?.scan || (scan as any) || {}) as Record<string, any>;
  const scanFindings = findingsData?.data || [];
  const firstFinding = scanFindings[0] || {};
  // The database stores UTC timestamps without a timezone marker.
  const parseTimestamp = (value: any): Date | null => {
    if (!value) return null;
    const raw = String(value).trim().replace(' ', 'T');
    const normalized = raw.length > 23 ? `${raw.slice(0, 23)}Z` : `${raw}Z`;
    const parsed = new Date(normalized);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  };
  const started = parseTimestamp(source.started_at);
  const completed = parseTimestamp(source.completed_at);
  const durationSeconds =
    started && completed
      ? Math.max(0, Math.round((completed.getTime() - started.getTime()) / 1000))
      : null;
  const severityCounts = scanFindings.reduce((acc: Record<string, number>, row: any) => {
    const key = String(row.severity || 'unknown').toLowerCase();
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});
  const s = {
    ...source,
    id: source.id,
    status: source.status,
    started_at: source.started_at,
    completed_at: source.completed_at,
    duration: durationSeconds,
    repository: source.repository || firstFinding.repository || 'not recorded',
    branch: source.branch || 'not recorded',
    commit: source.commit || firstFinding.commit_sha || null,
    triggered_by: source.triggered_by || 'not recorded',
    scanner: source.scanner || 'not recorded',
    config_profile: source.config_profile || 'default',
    ruleset: source.ruleset || 'default',
    error_message: source.error_message || source.error || null,
    findings_by_severity: severityCounts,
    total_findings: source.total_findings ?? scanFindings.length,
  };
  const statusColor = STATUS_COLORS[s.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Link to="/scans" className="p-2 rounded-lg hover:bg-dark-border transition-colors">
            <ArrowLeft className="w-5 h-5 text-dark-muted" />
          </Link>
          <div>
            <h1 className="text-2xl font-bold text-dark-text">Scan #{s.id}</h1>
            <p className="text-dark-muted mt-1">{s.repository} • {s.branch} • {s.commit?.slice(0, 8)}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetch()} className="btn-secondary">
            <RefreshCw className="w-4 h-4 mr-2" /> Refresh
          </button>
          {s.status === 'running' && (
            <button onClick={() => handleCancel()} className="btn-secondary text-red-400 hover:bg-red-500/10">
              <Stop className="w-4 h-4 mr-2" /> Cancel
            </button>
          )}
          {s.status === 'failed' && (
            <button onClick={() => handleRetry()} className="btn-secondary text-blue-400 hover:bg-blue-500/10">
              <RefreshCw className="w-4 h-4 mr-2" /> Retry
            </button>
          )}
          {['completed', 'failed', 'cancelled'].includes(s.status) && (
            <button onClick={() => handleDelete()} className="btn-secondary text-red-400 hover:bg-red-500/10">
              <Trash2 className="w-4 h-4 mr-2" /> Delete
            </button>
          )}
          <a
            href={`/api/scans/${s.id}/report`}
            className="btn-primary"
            download
          >
            <Download className="w-4 h-4 mr-2" /> Download Report
          </a>
        </div>
      </div>

      {/* Scan Overview */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Status</p>
              <p className="text-xl font-bold text-dark-text">
                <span className={`badge ${STATUS_COLORS[s.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                  {s.status}
                </span>
              </p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <span className="w-6 h-6 text-blue-400">📋</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Repository</p>
              <p className="text-xl font-bold text-dark-text">{s.repository}</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <span className="w-6 h-6 text-green-400">📦</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Branch</p>
              <p className="text-xl font-bold text-dark-text">{s.branch}</p>
            </div>
            <div className="p-3 rounded-xl bg-purple-500/20">
              <span className="w-6 h-6 text-purple-400">🌿</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Commit</p>
              <p className="text-xl font-bold text-dark-text font-mono">{s.commit?.slice(0, 12)}</p>
            </div>
            <div className="p-3 rounded-xl bg-orange-500/20">
              <span className="w-6 h-6 text-orange-400">🔖</span>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* Timing Info */}
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <Clock className="w-5 h-5" />
              Timing Information
            </h3>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <p className="text-sm text-dark-muted">Started</p>
                <p className="text-dark-text">{s.started_at ? formatRelativeTime(s.started_at) : 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Completed</p>
                <p className="text-dark-text">{s.completed_at ? formatRelativeTime(s.completed_at) : 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Duration</p>
                <p className="text-dark-text">{s.duration !== null && s.duration !== undefined ? `${s.duration}s` : 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Triggered By</p>
                <p className="text-dark-text">{s.triggered_by || 'N/A'}</p>
              </div>
            </div>
          </div>

          {/* Scan Configuration */}
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <span className="w-5 h-5">⚙️</span>
              Scan Configuration
            </h3>
            <div className="space-y-2 text-sm">
              <div className="flex justify-between">
                <span className="text-dark-muted">Scanner</span>
                <span className="text-dark-text">{s.scanner || 'N/A'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-dark-muted">Config Profile</span>
                <span className="text-dark-text">{s.config_profile || 'default'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-dark-muted">Ruleset</span>
                <span className="text-dark-text">{s.ruleset || 'default'}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Findings Summary */}
        <div className="space-y-6">
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <span className="w-5 h-5">🔍</span>
              Findings Summary
            </h3>
            <div className="grid grid-cols-2 gap-4">
              <div className="p-4 bg-red-500/10 rounded-lg border border-red-500/20">
                <p className="text-sm text-red-400">Critical</p>
                <p className="text-2xl font-bold text-red-400">{s.findings_by_severity?.critical || 0}</p>
              </div>
              <div className="p-4 bg-red-500/10 rounded-lg border border-red-500/20">
                <p className="text-sm text-red-400">High</p>
                <p className="text-2xl font-bold text-red-400">{s.findings_by_severity?.high || 0}</p>
              </div>
              <div className="p-4 bg-yellow-500/10 rounded-lg border border-yellow-500/20">
                <p className="text-sm text-yellow-400">Medium</p>
                <p className="text-2xl font-bold text-yellow-400">{s.findings_by_severity?.medium || 0}</p>
              </div>
              <div className="p-4 bg-green-500/10 rounded-lg border border-green-500/20">
                <p className="text-sm text-green-400">Low</p>
                <p className="text-2xl font-bold text-green-400">{s.findings_by_severity?.low || 0}</p>
              </div>
            </div>
            <div className="mt-4 p-4 bg-blue-500/10 rounded-lg border border-blue-500/20">
              <p className="text-sm text-blue-400">Total Findings</p>
              <p className="text-2xl font-bold text-blue-400">{s.total_findings || 0}</p>
            </div>
          </div>

          {/* Error Details (if failed) */}
          {s.status === 'failed' && s.error_message && (
            <div className="card p-6 border border-red-500/30 bg-red-500/5">
              <h3 className="text-lg font-semibold text-red-400 mb-2 flex items-center gap-2">
                <AlertCircle className="w-5 h-5" />
                Error Details
              </h3>
              <p className="text-red-300 font-mono text-sm whitespace-pre-wrap">{s.error_message}</p>
            </div>
          )}
        </div>
      </div>

      {/* Findings Table */}
      <div className="card">
        <div className="p-6 border-b border-dark-border flex items-center justify-between">
          <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
            <span className="w-5 h-5">🔍</span>
            Findings ({findingsData?.total || 0})
          </h3>
        </div>
        <div className="p-6">
          {findingsLoading ? (
            <div className="flex items-center justify-center h-64">
              <LoadingSpinner size="lg" />
            </div>
          ) : findingsData?.data?.length === 0 ? (
            <div className="text-center py-12">
              <span className="text-4xl mb-4 block">🔍</span>
              <p className="text-lg font-medium text-dark-text mb-2">No findings detected</p>
              <p className="text-dark-muted">This scan didn't detect any security issues</p>
            </div>
          ) : (
            <DataTable
              columns={FINDING_COLUMNS}
              data={findingsData?.data || []}
              sortConfig={{ key: 'severity', direction: 'desc' }}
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
                      <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'line_number':
                    return <span className="text-right text-dark-muted">{row.line_number}</span>;
                  case 'first_seen_at':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.first_seen_at)}</span>;
                  case 'actions':
                    return (
                      <button
                        onClick={() => navigate(`/findings/${row.id}`)}
                        className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                        title="View Details"
                      >
                        <span className="w-4 h-4">🔍</span>
                      </button>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No findings found"
              loading={findingsLoading}
            />
          )}
        </div>
      </div>
    </div>
  );
}

export default ScanDetail;