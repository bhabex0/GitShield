import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Brain, Zap, Shield, Terminal, MessageSquare } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const INTERACTION_COLUMNS = [
  { key: 'id', header: 'ID', width: '100px' },
  { key: 'model', header: 'Model', width: '140px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'threat_level', header: 'Threat', width: '100px' },
  { key: 'user', header: 'User', width: '140px' },
  { key: 'timestamp', header: 'Time', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const FINDING_COLUMNS = [
  { key: 'id', header: 'ID', width: '100px' },
  { key: 'interaction_id', header: 'Interaction', width: '120px' },
  { key: 'threat_type', header: 'Threat Type', width: '180px' },
  { key: 'severity', header: 'Severity', width: '120px' },
  { key: 'confidence', header: 'Confidence', width: '100px', align: 'right' },
  { key: 'detected_at', header: 'Detected', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function LLMSecurity() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'interactions' | 'findings' | 'models' | 'config'>('interactions');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    threat_type: [] as string[],
    severity: [] as string[],
    model: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'timestamp', direction: 'desc' });

  const { data: interactionsData, isLoading: interactionsLoading, error: interactionsError, refetch: refetchInteractions } = useQuery({
    queryKey: ['llm-interactions', search, filters],
    queryFn: () => api.get('/llm-security/interactions', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: findingsData, isLoading: findingsLoading, error: findingsError, refetch: refetchFindings } = useQuery({
    queryKey: ['llm-findings', search, filters],
    queryFn: () => api.get('/llm-security/findings', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const { data: modelsData, isLoading: modelsLoading, error: modelsError, refetch: refetchModels } = useQuery({
    queryKey: ['llm-models'],
    queryFn: () => api.get('/llm-security/models'),
    refetchInterval: 60000,
  });

  const { data: statsData } = useQuery({
    queryKey: ['llm-security-stats'],
    queryFn: () => api.get('/llm-security/stats'),
    refetchInterval: 30000,
  });

  const scanInteraction = useMutation({
    mutationFn: (data: any) => api.post('/llm-security/scan', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['llm-interactions'] });
      queryClient.invalidateQueries({ queryKey: ['llm-findings'] });
      toast.success('Interaction scanned');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to scan interaction'),
  });

  const rescanInteraction = useMutation({
    mutationFn: (id: string) => api.post(`/llm-security/interactions/${id}/rescan`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['llm-interactions'] });
      queryClient.invalidateQueries({ queryKey: ['llm-findings'] });
      toast.success('Interaction rescan triggered');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to rescan interaction'),
  });

  const filteredInteractions = useMemo(() => {
    if (!interactionsData?.data) return [];
    let results = interactionsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(i =>
        i.id?.toLowerCase().includes(s) ||
        i.user?.toLowerCase().includes(s) ||
        i.model?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [interactionsData, search]);

  const filteredFindings = useMemo(() => {
    if (!findingsData?.data) return [];
    let results = findingsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(f =>
        f.id?.toLowerCase().includes(s) ||
        f.interaction_id?.toLowerCase().includes(s) ||
        f.threat_type?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [findingsData, search]);

  if (activeTab === 'interactions' && interactionsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load interactions</h3>
        <p className="text-dark-muted mb-4">{interactionsError.message}</p>
        <button onClick={() => refetchInteractions()} className="btn-primary">Retry</button>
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
          <h1 className="page-title">LLM Security</h1>
          <p className="page-subtitle">Monitor and secure LLM interactions against prompt injection, data leakage, and misuse</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchInteractions()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
          <button className="btn-primary" onClick={() => navigate('/llm-security/scan')}>
            <Zap className="w-4 h-4 mr-2" /> Scan Interaction
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Interactions</p>
              <p className="text-2xl font-bold text-dark-text">{statsData?.total_interactions || 0}</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Brain className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Threats Detected</p>
              <p className="text-2xl font-bold text-red-400">{statsData?.threats_detected || 0}</p>
            </div>
            <div className="p-3 rounded-xl bg-red-500/20">
              <AlertTriangle className="w-6 h-6 text-red-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Blocked Attacks</p>
              <p className="text-2xl font-bold text-green-400">{statsData?.blocked_attacks || 0}</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <CheckCircle className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">RAG Leakage</p>
              <p className="text-2xl font-bold text-yellow-400">{statsData?.rag_leakage_detected || 0}</p>
            </div>
            <div className="p-3 rounded-xl bg-yellow-500/20">
              <AlertTriangle className="w-6 h-6 text-yellow-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('interactions')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'interactions' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <MessageSquare className="w-4 h-4 mr-2 inline" />
          Interactions
        </button>
        <button
          onClick={() => setActiveTab('findings')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'findings' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <AlertTriangle className="w-4 h-4 mr-2 inline" />
          Findings
        </button>
        <button
          onClick={() => setActiveTab('models')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'models' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Brain className="w-4 h-4 mr-2 inline" />
          Models
        </button>
        <button
          onClick={() => setActiveTab('config')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'config' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Shield className="w-4 h-4 mr-2 inline" />
          Configuration
        </button>
      </div>

      {activeTab === 'interactions' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search interactions... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search interactions" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchInteractions()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Interactions Table */}
          <div className="card">
            <DataTable
              columns={INTERACTION_COLUMNS}
              data={filteredInteractions}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'status':
                    return (
                      <span className={`badge ${row.status === 'blocked' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.status === 'flagged' ? 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30' : 'bg-green-500/20 text-green-300 border-green-500/30'}`}>
                        {row.status}
                      </span>
                    );
                  case 'threat_level':
                    return (
                      <span className={`badge ${row.threat_level === 'critical' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.threat_level === 'high' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.threat_level === 'medium' ? 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30' : 'bg-green-500/20 text-green-300 border-green-500/30'}`}>
                        {row.threat_level}
                      </span>
                    );
                  case 'timestamp':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.timestamp)}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/llm-security/interactions/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => rescanInteraction(row.id)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="Rescan"
                        >
                          <RefreshCw className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No interactions found"
              loading={interactionsLoading}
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
                  case 'threat_type':
                    return <span className="font-mono text-sm">{row.threat_type}</span>;
                  case 'severity':
                    return (
                      <span className={`badge ${SEVERITY_COLORS[row.severity as keyof typeof SEVERITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.severity}
                      </span>
                    );
                  case 'confidence':
                    return <span className="text-right font-mono">{row.confidence}%</span>;
                  case 'detected_at':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.detected_at)}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/llm-security/findings/${row.id}`)}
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
              emptyMessage="No findings detected"
              loading={findingsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'models' && (
        <div className="card">
          <div className="p-6 border-b border-dark-border flex items-center justify-between">
            <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
              <Brain className="w-5 h-5" />
              Registered Models
            </h3>
            <button className="btn-primary" onClick={() => navigate('/llm-security/models/new')}>
              <Plus className="w-4 h-4 mr-2" /> Register Model
            </button>
          </div>
          <div className="p-6">
            {/* Models table would go here */}
            <div className="text-center py-12">
              <Brain className="text-4xl mb-4 block text-primary-400" />
              <p className="text-lg font-medium text-dark-text mb-2">No models registered</p>
              <p className="text-dark-muted">Register your LLM models to enable security monitoring</p>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'config' && (
        <div className="space-y-6">
          <div className="card p-6">
            <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5" />
              Security Policies
            </h3>
            <div className="space-y-4">
              <label className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Block Prompt Injection</p>
                  <p className="text-sm text-dark-muted">Detect and block prompt injection attempts</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </label>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Detect RAG Leakage</p>
                  <p className="text-sm text-dark-muted">Detect sensitive data leakage in RAG responses</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Block System Prompt Leakage</p>
                  <p className="text-sm text-dark-muted">Prevent system prompt extraction</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" />
                  <div className="w-11 h-6 bg-gray-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer peer-checked:after:translate-x-full rtl:peer-checked:after:-translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-blue-600"></div>
                </label>
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium text-dark-text">Block Training Data Leakage</p>
                  <p className="text-sm text-dark-muted">Prevent training data extraction</p>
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

export default LLMSecurity;