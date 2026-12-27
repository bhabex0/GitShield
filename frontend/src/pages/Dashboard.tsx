import { useQuery } from '@tanstack/react-query';
import { TrendingUp, TrendingDown, AlertTriangle, AlertCircle, CheckCircle, Clock, GitBranch, Database, Shield, Package, Brain, Map, Activity, Zap, HardDrive, Globe, Wrench } from 'lucide-react';
import { formatRelativeTime, formatSeverity, getSeverityColor, SEVERITY_ORDER } from '../types';
import { api } from '../api/client';
import { CardStat } from '../components/CardStat';
import { Chart } from '../components/Chart';
import { FindingsTable } from '../components/FindingsTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { Link } from 'react-router-dom';

export function Dashboard() {
  const { data: stats, isLoading: statsLoading } = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn: () => api.get('/stats'),
    refetchInterval: 30000,
  });

  const { data: recentFindings, isLoading: findingsLoading } = useQuery({
    queryKey: ['recent-findings'],
    queryFn: () => api.get('/findings', { params: { limit: 10, sort: 'first_seen_at', order: 'desc' } }),
    refetchInterval: 30000,
  });

  const { data: recentScans, isLoading: scansLoading } = useQuery({
    queryKey: ['recent-scans'],
    queryFn: () => api.get('/scans', { params: { limit: 5, order: 'desc' } }),
    refetchInterval: 30000,
  });

  const { data: compliance } = useQuery({
    queryKey: ['compliance-dashboard'],
    queryFn: () => api.get('/compliance/dashboard'),
    refetchInterval: 60000,
  });

  const { data: health, isError: healthError } = useQuery({
    queryKey: ['system-health'],
    queryFn: () => api.get('/health/detailed'),
    refetchInterval: 30000,
    retry: 0,
  });

  const formatTrend = (current?: number, previous?: number): string => {
    if (current === undefined || previous === undefined) return 'no data';
    const diff = current - previous;
    if (diff === 0) return 'no change (7d)';
    return `${diff > 0 ? '+' : ''}${diff} (7d)`;
  };

  const trends = stats?.trends || {};
  const statsCards = [
    {
      label: 'Total Findings',
      value: stats?.total_findings || 0,
      change: formatTrend(trends.total_findings?.current, trends.total_findings?.previous),
      positive: false,
      icon: AlertTriangle,
      color: 'text-red-400',
    },
    {
      label: 'Critical',
      value: stats?.by_severity?.critical ?? stats?.critical_count ?? 0,
      change: formatTrend(trends.critical?.current, trends.critical?.previous),
      positive: false,
      icon: AlertCircle,
      color: 'text-red-400',
    },
    {
      label: 'High',
      value: stats?.by_severity?.high ?? stats?.high_count ?? 0,
      change: formatTrend(trends.high?.current, trends.high?.previous),
      positive: false,
      icon: AlertTriangle,
      color: 'text-orange-400',
    },
    {
      label: 'Repositories',
      value: stats?.repositories_scanned ?? stats?.total_repos ?? 0,
      change: formatTrend(trends.repositories_scanned?.current, trends.repositories_scanned?.previous),
      positive: true,
      icon: Database,
      color: 'text-blue-400',
    },
  ];

  const recentFindingsData = recentFindings?.data || [];
  const sortedFindings = [...recentFindingsData].sort((a, b) => 
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  ).slice(0, 10);

  if (statsLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="page-header">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <p className="page-subtitle">Overview of your security posture</p>
        </div>
        <div className="flex items-center gap-3">
          <span className={`px-3 py-1 rounded-full text-sm font-medium ${
            stats?.scan_status === 'completed' || stats?.scan_status === 'healthy' ? 'bg-green-500/20 text-green-300' :
            stats?.scan_status === 'running' ? 'bg-blue-500/20 text-blue-300' :
            stats?.scan_status === 'failed' || stats?.scan_status === 'cancelled' ? 'bg-red-500/20 text-red-300' :
            'bg-gray-500/20 text-gray-400'
          }`}>
            {stats?.scan_status === 'completed' || stats?.scan_status === 'healthy' ? '● Last scan completed' :
             stats?.scan_status === 'running' ? '● Scan running' :
             stats?.scan_status === 'failed' ? '● Last scan failed' :
             stats?.scan_status === 'cancelled' ? '● Last scan cancelled' :
             '● No scan recorded'}
          </span>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {statsCards.map((stat, index) => {
          return <CardStat key={index} {...stat} />;
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Recent Findings & Scans */}
        <div className="lg:col-span-2 space-y-6">
          {/* Recent Findings */}
          <div className="card">
            <div className="flex items-center justify-between p-6 border-b border-dark-border">
              <h2 className="text-lg font-semibold text-dark-text">Recent Findings</h2>
              <Link to="/findings" className="text-sm text-primary-400 hover:text-primary-300">View all</Link>
            </div>
            <div className="p-6">
              {findingsLoading ? (
                <div className="space-y-4">
                  {[1, 2, 3].map(i => (
                    <div key={i} className="skeleton h-16 rounded-lg" />
                  ))}
                </div>
              ) : sortedFindings.length === 0 ? (
                <div className="empty-state">
                  <AlertCircle className="empty-state-icon" />
                  <p className="empty-state-title">No findings yet</p>
                  <p className="empty-state-description">Run a scan to detect security issues</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {sortedFindings.map((finding) => (
                    <div key={finding.id} className="flex items-center gap-4 p-4 bg-dark-bg/50 rounded-lg hover:bg-dark-card/50 transition-colors">
                      <div className={`w-3 h-3 rounded-full ${getSeverityColor(finding.severity)}`} />
                      <div className="flex-1 min-w-0">
                        <p className="font-medium text-dark-text truncate">{finding.rule_name}</p>
                        <p className="text-sm text-dark-muted truncate">{finding.file_path}:{finding.line_number}</p>
                      </div>
                      <span className={`badge badge-${formatSeverity(finding.severity).toLowerCase()}`}>
                        {formatSeverity(finding.severity)}
                      </span>
                      <span className="text-sm text-dark-muted">{formatRelativeTime(finding.first_seen_at)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Recent Scans */}
            <div className="card">
              <div className="flex items-center justify-between p-6 border-b border-dark-border">
                <h2 className="text-lg font-semibold text-dark-text">Recent Scans</h2>
                <Link to="/scans" className="text-sm text-primary-400 hover:text-primary-300">View all</Link>
              </div>
              <div className="p-6">
                {scansLoading ? (
                  <div className="space-y-4">
                    {[1, 2, 3].map(i => (
                      <div key={i} className="skeleton h-16 rounded-lg" />
                    ))}
                  </div>
                ) : (
                  <div className="space-y-4">
                    {(recentScans?.data || []).slice(0, 5).map((scan) => (
                      <div key={scan.id} className="flex items-center justify-between p-4 bg-dark-bg/50 rounded-lg">
                        <div className="flex items-center gap-4">
                          <div className={`w-2 h-2 rounded-full ${scan.status === 'completed' ? 'bg-green-400' : scan.status === 'running' ? 'bg-blue-400' : 'bg-red-400'}`} />
                          <div>
                            <p className="font-medium text-dark-text">{scan.repo || 'Unknown repo'}</p>
                            <p className="text-sm text-dark-muted">{scan.branch} • {scan.commit_sha?.slice(0, 8)}</p>
                          </div>
                        </div>
                        <div className="text-right">
                          <span className={`badge ${scan.status === 'completed' ? 'bg-green-500/20 text-green-300' : scan.status === 'running' ? 'bg-blue-500/20 text-blue-300' : 'bg-red-500/20 text-red-300'}`}>
                            {scan.status}
                          </span>
                          <p className="text-xs text-dark-muted mt-1">{scan.duration_seconds ? `${scan.duration_seconds}s` : '-'}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Compliance & Quick Actions */}
          <div className="space-y-6">
            {/* Compliance Score */}
            <div className="card">
              <div className="p-6">
                <div className="flex items-center justify-between mb-6">
                  <h2 className="text-lg font-semibold text-dark-text">Compliance Posture</h2>
                  <Link to="/compliance" className="text-sm text-primary-400 hover:text-primary-300">View details</Link>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  {compliance?.frameworks && Object.entries(compliance.frameworks).map(([key, fw]) => (
                    <div key={key} className="p-4 bg-dark-bg/50 rounded-lg">
                      <div className="flex items-center justify-between mb-2">
                        <span className="font-medium text-dark-text">{fw.name}</span>
                        <span className={`text-2xl font-bold ${fw.summary?.pass >= fw.summary?.total * 0.8 ? 'text-green-400' : fw.summary?.pass >= fw.summary?.total * 0.5 ? 'text-yellow-400' : 'text-red-400'}`}>
                          {fw.summary?.pass || 0}/{fw.summary?.total || 0}
                        </span>
                      </div>
                      <div className="h-2 bg-dark-border rounded-full overflow-hidden">
                        <div 
                          className="h-full bg-green-400 rounded-full transition-all duration-500"
                          style={{ width: `${((fw.summary?.pass || 0) / (fw.summary?.total || 1)) * 100}%` }}
                        />
                      </div>
                      <p className="text-xs text-dark-muted mt-1">{fw.summary?.fail || 0} failing controls</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Quick Actions */}
            <div className="card">
              <div className="p-6">
                <h2 className="text-lg font-semibold text-dark-text mb-4">Quick Actions</h2>
                <div className="grid grid-cols-2 gap-3">
                  <button className="btn-secondary w-full justify-start gap-3 p-4 hover:bg-primary-500/10 border-primary-500/20">
                    <Zap className="w-5 h-5 text-primary-400" />
                    <div>
                      <p className="font-medium text-dark-text">Run Enterprise Scan</p>
                      <p className="text-sm text-dark-muted">Full Sprint 1+2+3 scan</p>
                    </div>
                  </button>
                  <button className="btn-secondary w-full justify-start gap-3 p-4">
                    <Shield className="w-5 h-5 text-blue-400" />
                    <div>
                      <p className="font-medium text-dark-text">Run Compliance Check</p>
                      <p className="text-sm text-dark-muted">GDPR, SOC2, HIPAA, PCI-DSS</p>
                    </div>
                  </button>
                  <button className="btn-secondary w-full justify-start gap-3 p-4">
                    <Package className="w-5 h-5 text-green-400" />
                    <div>
                      <p className="font-medium text-dark-text">Supply Chain Scan</p>
                      <p className="text-sm text-dark-muted">Dependencies & SBOM</p>
                    </div>
                  </button>
                  <button className="btn-secondary w-full justify-start gap-3 p-4">
                    <Brain className="w-5 h-5 text-purple-400" />
                    <div>
                      <p className="font-medium text-dark-text">LLM Security Scan</p>
                      <p className="text-sm text-dark-muted">Prompt injection & RAG</p>
                    </div>
                  </button>
                </div>
              </div>
            </div>

            {/* System Health */}
            <div className="card">
              <div className="p-6">
                <h2 className="text-lg font-semibold text-dark-text mb-4">System Health</h2>
                <div className="grid grid-cols-2 gap-4">
                  <div className="p-4 bg-dark-bg/50 rounded-lg">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-sm text-dark-muted">API Status</span>
                      <span className={healthError ? 'text-red-400 font-medium' : 'text-green-400 font-medium'}>
                        {healthError ? 'Unreachable' : 'Operational'}
                      </span>
                    </div>
                    <div className="h-2 bg-dark-border rounded-full overflow-hidden">
                      <div className={`h-full rounded-full ${healthError ? 'bg-red-400' : 'bg-green-400'}`} style={{ width: healthError ? '0%' : '100%' }} />
                    </div>
                  </div>
                  <div className="p-4 bg-dark-bg/50 rounded-lg">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-sm text-dark-muted">Database</span>
                      <span className={health?.checks?.database?.connected ? 'text-green-400 font-medium' : 'text-red-400 font-medium'}>
                        {health?.checks?.database?.connected ? 'Connected' : 'Unavailable'}
                      </span>
                    </div>
                    <div className="h-2 bg-dark-border rounded-full overflow-hidden">
                      <div className={`h-full rounded-full ${health?.checks?.database?.connected ? 'bg-green-400' : 'bg-red-400'}`} style={{ width: health?.checks?.database?.connected ? '100%' : '0%' }} />
                    </div>
                  </div>
                  <div className="p-4 bg-dark-bg/50 rounded-lg">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-sm text-dark-muted">Workers</span>
                      <span className="text-gray-400 font-medium">not tracked</span>
                    </div>
                    <div className="h-2 bg-dark-border rounded-full overflow-hidden">
                      <div className="h-full bg-gray-500 rounded-full" style={{ width: '0%' }} />
                    </div>
                  </div>
                  <div className="p-4 bg-dark-bg/50 rounded-lg">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-sm text-dark-muted">Queue</span>
                      <span className="text-gray-400 font-medium">not tracked</span>
                    </div>
                    <div className="h-2 bg-dark-border rounded-full overflow-hidden">
                      <div className="h-full bg-gray-500 rounded-full" style={{ width: '0%' }} />
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;


