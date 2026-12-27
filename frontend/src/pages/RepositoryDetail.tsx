import { useParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {ArrowLeft, Clock, CheckCircle, AlertCircle, AlertTriangle, X, Download, RefreshCw, Play, Pause, Square as Stop, Trash2, Link as LinkIcon, GitBranch} from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';

const FINDING_COLUMNS = [
  { key: 'severity', header: 'Severity', width: '100px' },
  { key: 'rule_name', header: 'Rule', minWidth: '200px' },
  { key: 'category', header: 'Category', width: '140px' },
  { key: 'file_path', header: 'File', minWidth: '200px' },
  { key: 'line_number', header: 'Line', width: '80px', align: 'right' },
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

export function RepositoryDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const { data: repo, isLoading, error, refetch } = useQuery({
    queryKey: ['repository', id],
    queryFn: () => api.get(`/repositories/${id}`),
    enabled: !!id,
    retry: 1,
  });

  const { data: findingsData, isLoading: findingsLoading } = useQuery({
    queryKey: ['repository-findings', id],
    queryFn: () => api.get(`/repositories/${id}/findings`, { params: { limit: 1000 } }),
    enabled: !!id,
    refetchInterval: 30000,
  });

  const { data: scansData } = useQuery({
    queryKey: ['repository-scans', id],
    queryFn: () => api.get(`/repositories/${id}/scans`, { params: { limit: 20 } }),
    enabled: !!id,
    refetchInterval: 30000,
  });

  const triggerScan = useMutation({
    mutationFn: () => api.post(`/repositories/${id}/scan`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repository', id] });
      queryClient.invalidateQueries({ queryKey: ['repository-scans', id] });
      toast.success('Scan triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to trigger scan'),
  });

  const deleteRepo = useMutation({
    mutationFn: () => api.delete(`/repositories/${id}`),
    onSuccess: () => {
      toast.success('Repository removed');
      navigate('/repositories');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to remove repository'),
  });

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  if (error || !repo) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Repository not found</h3>
        <p className="text-dark-muted mb-4">The repository you're looking for doesn't exist or has been removed.</p>
        <Link to="/repositories" className="btn-primary inline-flex">Back to Repositories</Link>
      </div>
    );
  }

  const source = ((repo as any)?.repository || (repo as any) || {}) as Record<string, any>;
  const fullName = String(source.repo_full_name || source.full_name || '');
  const [ownerName, repoName] = fullName.includes('/')
    ? fullName.split('/')
    : [String(source.owner || ''), fullName];
  const r = {
    ...source,
    name: repoName || source.name || fullName,
    full_name: fullName,
    owner: ownerName || source.owner,
    private: source.private ?? (String(source.visibility || '').toLowerCase() === 'private'),
    clone_url: source.clone_url || source.html_url || '',
    ssh_url: source.ssh_url || '',
    last_scan: source.last_scan || source.last_scanned_at || null,
    size: source.size ?? null,
  };
  const recentScans = scansData?.data || [];
  const repoFindings = findingsData?.data || [];
  const visibilityColor = r.private ? 'bg-red-500/20 text-red-300 border-red-500/30' : 'bg-green-500/20 text-green-300 border-green-500/30';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Link to="/repositories" className="p-2 rounded-lg hover:bg-dark-border transition-colors">
            <ArrowLeft className="w-5 h-5 text-dark-muted" />
          </Link>
          <div>
            <h1 className="text-2xl font-bold text-dark-text">{r.name}</h1>
            <p className="text-dark-muted mt-1">{r.full_name} • {r.owner}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetch()} className="btn-secondary">
            <RefreshCw className="w-4 h-4 mr-2" /> Refresh
          </button>
          <button
            onClick={() => triggerScan.mutate()}
            disabled={triggerScan.isPending}
            className="btn-primary"
          >
            <span className="w-4 h-4 mr-2">▶</span> Trigger Scan
          </button>
          <button
            onClick={() => deleteRepo.mutate()}
            className="btn-secondary text-red-400 hover:bg-red-500/10"
          >
            <Trash2 className="w-4 h-4 mr-2" /> Remove
          </button>
        </div>
      </div>

      {/* Repository Overview */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Visibility</p>
              <p className="text-xl font-bold text-dark-text">
                <span className={`badge ${r.private ? 'bg-red-500/20 text-red-300 border-red-500/30' : 'bg-green-500/20 text-green-300 border-green-500/30'}`}>
                  {r.private ? 'Private' : 'Public'}
                </span>
              </p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <span className="w-6 h-6 text-blue-400">🔒</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Default Branch</p>
              <p className="text-xl font-bold text-dark-text">{r.default_branch || 'main'}</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <span className="w-6 h-6 text-green-400">🌿</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Owner</p>
              <p className="text-xl font-bold text-dark-text">{r.owner}</p>
            </div>
            <div className="p-3 rounded-xl bg-purple-500/20">
              <span className="w-6 h-6 text-purple-400">👤</span>
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Last Scan</p>
              <p className="text-xl font-bold text-dark-text">{r.last_scan ? formatRelativeTime(r.last_scan) : 'Never'}</p>
            </div>
            <div className="p-3 rounded-xl bg-orange-500/20">
              <span className="w-6 h-6 text-orange-400">📅</span>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* Recent Scans */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <span className="w-5 h-5">📋</span>
                Recent Scans
              </h3>
            </div>
            <div className="p-6">
              {recentScans.length === 0 ? (
                <div className="text-center py-12">
                  <span className="text-4xl mb-4 block">📋</span>
                  <p className="text-lg font-medium text-dark-text mb-2">No recent scans</p>
                  <p className="text-dark-muted">Trigger a scan to see results here</p>
                </div>
              ) : (
                <ul className="space-y-2">
                  {recentScans.map((scan: any) => (
                    <li key={scan.id} className="flex items-center justify-between gap-4 py-2 border-b border-dark-border/50 last:border-0">
                      <div className="min-w-0">
                        <p className="text-sm text-dark-text truncate">
                          {scan.scan_uuid || `scan-${scan.id}`}
                        </p>
                        <p className="text-xs text-dark-muted">
                          {scan.started_at ? formatRelativeTime(scan.started_at) : 'unknown start'}
                          {scan.total_findings != null ? ` • ${scan.total_findings} findings` : ''}
                        </p>
                      </div>
                      <span className={`badge ${scan.status === 'completed' ? 'bg-green-500/20 text-green-300 border-green-500/30' : scan.status === 'failed' ? 'bg-red-500/20 text-red-300 border-red-500/30' : 'bg-blue-500/20 text-blue-300 border-blue-500/30'}`}>
                        {scan.status}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Findings */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <AlertCircle className="w-5 h-5" />
                Findings
              </h3>
              <Link to="/findings" className="text-sm text-primary-400 hover:text-primary-300">
                View all
              </Link>
            </div>
            <div className="p-6">
              <DataTable
                columns={FINDING_COLUMNS}
                data={repoFindings}
                loading={findingsLoading}
                emptyMessage="No findings recorded for this repository"
                renderCell={(column, row) => {
                  switch (column.key) {
                    case 'severity':
                      return (
                        <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                          {row.severity}
                        </span>
                      );
                    case 'first_seen_at':
                      return row.first_seen_at ? formatRelativeTime(row.first_seen_at) : '-';
                    default:
                      return (row as any)[column.key as string] ?? '-';
                  }
                }}
              />
            </div>
          </div>
        </div>

        <div className="space-y-6">
          {/* Repository Info */}
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <LinkIcon className="w-5 h-5" />
              Repository Information
            </h3>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <p className="text-sm text-dark-muted">Full Name</p>
                <p className="text-dark-text font-mono text-sm">{r.full_name}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Clone URL</p>
                <p className="text-dark-text font-mono text-sm truncate max-w-xs">{r.clone_url || 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">SSH URL</p>
                <p className="text-dark-text font-mono text-sm truncate max-w-xs">{r.ssh_url || 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Created</p>
                <p className="text-dark-text">{r.created_at ? formatRelativeTime(r.created_at) : 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Updated</p>
                <p className="text-dark-text">{r.updated_at ? formatRelativeTime(r.updated_at) : 'N/A'}</p>
              </div>
              <div>
                <p className="text-sm text-dark-muted">Size</p>
                <p className="text-dark-text">{r.size ? `${Math.round(r.size / 1024)} KB` : 'N/A'}</p>
              </div>
            </div>
          </div>

          {/* Actions */}
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <Trash2 className="w-5 h-5 text-red-400" />
              Danger Zone
            </h3>
            <p className="text-sm text-dark-muted mb-4">Once you remove this repository, it will no longer be monitored for secrets. This action cannot be undone.</p>
            <button
              onClick={() => deleteRepo.mutate()}
              className="btn-secondary text-red-400 hover:bg-red-500/10 border-red-500/30"
            >
              <Trash2 className="w-4 h-4 mr-2" /> Remove Repository from Monitoring
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default RepositoryDetail;