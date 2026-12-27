import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Map, Target, GitBranch, Zap, Shield, Layers, Network, ZapOff } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const PATH_COLUMNS = [
  { key: 'id', header: 'Path ID', width: '100px' },
  { key: 'entry_point', header: 'Entry Point', minWidth: '200px' },
  { key: 'target', header: 'Target', minWidth: '200px' },
  { key: 'risk_score', header: 'Risk', width: '100px', align: 'right' },
  { key: 'steps', header: 'Steps', width: '80px', align: 'right' },
  { key: 'techniques', header: 'Techniques', width: '200px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'discovered_at', header: 'Discovered', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const NODE_COLUMNS = [
  { key: 'id', header: 'Node ID', width: '120px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'name', header: 'Name', minWidth: '200px' },
  { key: 'criticality', header: 'Criticality', width: '120px' },
  { key: 'connections', header: 'Connections', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const EDGE_COLUMNS = [
  { key: 'id', header: 'Edge ID', width: '120px' },
  { key: 'source', header: 'Source', minWidth: '200px' },
  { key: 'target', header: 'Target', minWidth: '200px' },
  { key: 'type', header: 'Type', width: '140px' },
  { key: 'risk', header: 'Risk', width: '100px', align: 'right' },
  { key: 'actions', header: '', width: '100px' },
];

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

const NODE_TYPE_COLORS = {
  asset: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  identity: 'bg-green-500/20 text-green-300 border-green-500/30',
  vulnerability: 'bg-red-500/20 text-red-300 border-red-500/30',
  configuration: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  network: 'bg-purple-500/20 text-purple-300 border-purple-500/30',
  data: 'bg-green-500/20 text-green-300 border-green-500/30',
};

const EDGE_TYPE_COLORS = {
  exploit: 'bg-red-500/20 text-red-300 border-red-500/30',
  lateral_movement: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  privilege_escalation: 'bg-red-500/20 text-red-300 border-red-500/30',
  credential_access: 'bg-purple-500/20 text-purple-300 border-purple-500/30',
  discovery: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  collection: 'bg-green-500/20 text-green-300 border-green-500/30',
  connects_to: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

const CRITICALITY_COLORS = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-red-500/20 text-red-300 border-red-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-300 border-green-500/30',
  crown_jewel: 'bg-purple-500/20 text-purple-300 border-purple-500/30',
  entry_point: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
};

export function AttackPaths() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<'paths' | 'graph' | 'nodes' | 'edges'>('paths');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    status: [] as string[],
    min_risk: 0,
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'risk_score', direction: 'desc' });

  const { data: pathsData, isLoading: pathsLoading, error: pathsError, refetch: refetchPaths } = useQuery({
    queryKey: ['attack-paths', search, filters],
    queryFn: () => api.get('/attack-paths', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: nodesData, isLoading: nodesLoading, error: nodesError, refetch: refetchNodes } = useQuery({
    queryKey: ['attack-nodes', search, filters],
    queryFn: () => api.get('/attack-paths/nodes', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: edgesData, isLoading: edgesLoading, error: edgesError, refetch: refetchEdges } = useQuery({
    queryKey: ['attack-edges', search, filters],
    queryFn: () => api.get('/attack-paths/edges', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 60000,
  });

  const { data: graphData } = useQuery({
    queryKey: ['attack-graph'],
    queryFn: () => api.get('/attack-paths/graph'),
    refetchInterval: 60000,
  });

  const findPaths = useMutation({
    mutationFn: (data: any) => api.post('/attack-paths/find', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['attack-paths'] });
      toast.success('Path finding completed');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to find paths'),
  });

  const filteredPaths = useMemo(() => {
    if (!pathsData?.data) return [];
    let results = pathsData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(p =>
        p.id?.toLowerCase().includes(s) ||
        p.entry_point?.toLowerCase().includes(s) ||
        p.target?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [pathsData, search]);

  const filteredNodes = useMemo(() => {
    if (!nodesData?.data) return [];
    let results = nodesData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(n =>
        n.id?.toLowerCase().includes(s) ||
        n.name?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [nodesData, search]);

  const filteredEdges = useMemo(() => {
    if (!edgesData?.data) return [];
    let results = edgesData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(e =>
        e.id?.toLowerCase().includes(s) ||
        e.source?.toLowerCase().includes(s) ||
        e.target?.toLowerCase().includes(s)
      );
    }
    return results;
  }, [edgesData, search]);

  if (activeTab === 'paths' && pathsError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load attack paths</h3>
        <p className="text-dark-muted mb-4">{pathsError.message}</p>
        <button onClick={() => refetchPaths()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'nodes' && nodesError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load nodes</h3>
        <p className="text-dark-muted mb-4">{nodesError.message}</p>
        <button onClick={() => refetchNodes()} className="btn-primary">Retry</button>
      </div>
    );
  }

  if (activeTab === 'edges' && edgesError) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load edges</h3>
        <p className="text-dark-muted mb-4">{edgesError.message}</p>
        <button onClick={() => refetchEdges()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-6">
        <div>
          <h1 className="page-title">Attack Path Analysis</h1>
          <p className="page-subtitle">Discover and visualize attack paths through your infrastructure using MITRE ATT&CK mapping</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetchPaths()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
          <button onClick={() => findPaths.mutate({})} disabled={findPaths.isPending} className="btn-primary">
            <Target className="w-4 h-4 mr-2" /> Find Attack Paths
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Total Paths</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-blue-500/20">
              <Map className="w-6 h-6 text-blue-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Critical Paths</p>
              <p className="text-2xl font-bold text-red-400">0</p>
            </div>
            <div className="p-3 rounded-xl bg-red-500/20">
              <Target className="w-6 h-6 text-red-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Nodes</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-green-500/20">
              <Layers className="w-6 h-6 text-green-400" />
            </div>
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-dark-muted">Edges</p>
              <p className="text-2xl font-bold text-dark-text">0</p>
            </div>
            <div className="p-3 rounded-xl bg-purple-500/20">
              <Network className="w-6 h-6 text-purple-400" />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6 border-b border-dark-border">
        <button
          onClick={() => setActiveTab('paths')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'paths' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Map className="w-4 h-4 mr-2 inline" />
          Paths
        </button>
        <button
          onClick={() => setActiveTab('graph')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'graph' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Network className="w-4 h-4 mr-2 inline" />
          Graph View
        </button>
        <button
          onClick={() => setActiveTab('nodes')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'nodes' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Layers className="w-4 h-4 mr-2 inline" />
          Nodes
        </button>
        <button
          onClick={() => setActiveTab('edges')}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-all ${activeTab === 'edges' ? 'text-primary-400 border-primary-500' : 'text-dark-muted hover:text-dark-text'}`}
        >
          <Zap className="w-4 h-4 mr-2 inline" />
          Edges
        </button>
      </div>

      {activeTab === 'paths' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search paths... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search paths" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchPaths()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Paths Table */}
          <div className="card">
            <DataTable
              columns={PATH_COLUMNS}
              data={filteredPaths}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'risk_score':
                    return (
                      <span className={`font-mono font-medium ${row.risk_score >= 80 ? 'text-red-400' : row.risk_score >= 50 ? 'text-yellow-400' : 'text-green-400'}`}>
                        {row.risk_score}
                      </span>
                    );
                  case 'techniques':
                    return <span className="text-sm">{row.techniques?.join(', ') || 'N/A'}</span>;
                  case 'status':
                    return (
                      <span className={`badge ${row.status === 'active' ? 'bg-red-500/20 text-red-300 border-red-500/30' : row.status === 'mitigated' ? 'bg-green-500/20 text-green-300 border-green-500/30' : 'bg-gray-500/20 text-gray-400'}`}>
                        {row.status}
                      </span>
                    );
                  case 'discovered_at':
                    return <span className="text-right text-dark-muted">{formatRelativeTime(row.discovered_at)}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/attack-paths/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/attack-paths/${row.id}/graph`)}
                          className="p-1.5 rounded hover:bg-purple-500/10 text-purple-400 hover:text-purple-300 transition-colors"
                          title="View Graph"
                        >
                          <Network className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No attack paths found. Click 'Find Attack Paths' to discover paths."
              loading={pathsLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'graph' && (
        <div className="card h-[600px]">
          <div className="p-6 border-b border-dark-border flex items-center justify-between">
            <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
              <Network className="w-5 h-5" />
              Attack Graph Visualization
            </h3>
            <div className="flex items-center gap-2">
              <select className="input w-auto" defaultValue="force" aria-label="Traversal mode">
                <option value="force">Force Directed</option>
                <option value="hierarchical">Hierarchical</option>
                <option value="circular">Circular</option>
              </select>
              <button className="btn-secondary" aria-label="Refresh" title="Refresh"><RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>
          <div className="h-[500px] flex items-center justify-center">
            <div className="text-center text-dark-muted">
              <Network className="text-6xl mb-4 mx-auto text-primary-400/50" />
              <p className="text-lg font-medium text-dark-text mb-2">Graph Visualization</p>
              <p className="text-dark-muted">Attack graph visualization would be rendered here using a graph library like Cytoscape.js or D3.js</p>
              <div className="mt-4 flex justify-center gap-4">
                <button className="btn-secondary">
                  <Download className="w-4 h-4 mr-2" /> Export Graph
                </button>
                <button className="btn-secondary">
                  <Share2 className="w-4 h-4 mr-2" /> Share View
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'nodes' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search nodes... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search nodes" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchNodes()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Nodes Table */}
          <div className="card">
            <DataTable
              columns={NODE_COLUMNS}
              data={filteredNodes}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return (
                      <span className={`badge ${NODE_TYPE_COLORS[row.type as keyof typeof NODE_TYPE_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.type}
                      </span>
                    );
                  case 'criticality':
                    return (
                      <span className={`badge ${CRITICALITY_COLORS[row.criticality as keyof typeof CRITICALITY_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.criticality}
                      </span>
                    );
                  case 'connections':
                    return <span className="text-right font-mono">{row.connections}</span>;
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/attack-paths/nodes/${row.id}`)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                          title="View Details"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => navigate(`/attack-paths/nodes/${row.id}/paths`)}
                          className="p-1.5 rounded hover:bg-purple-500/10 text-purple-400 hover:text-purple-300 transition-colors"
                          title="View Paths"
                        >
                          <Target className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  default:
                    return <span>{row[column.key]}</span>;
                }
              }}
              emptyMessage="No nodes found"
              loading={nodesLoading}
            />
          </div>
        </>
      )}

      {activeTab === 'edges' && (
        <>
          {/* Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
            <div className="flex-1">
              <div className="relative max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
                <input
                  type="search"
                  placeholder="Search edges... (⌘K)"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="input pl-10 w-full" aria-label="Search edges" />
                <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => refetchEdges()} className="btn-secondary" aria-label="Refresh" title="Refresh">
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Edges Table */}
          <div className="card">
            <DataTable
              columns={EDGE_COLUMNS}
              data={filteredEdges}
              sortConfig={sortConfig}
              onSort={() => {}}
              renderCell={(column, row) => {
                switch (column.key) {
                  case 'type':
                    return (
                      <span className={`badge ${EDGE_TYPE_COLORS[row.type as keyof typeof EDGE_TYPE_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                        {row.type}
                      </span>
                    );
                  case 'risk':
                    return (
                      <span className={`font-mono font-medium ${row.risk >= 80 ? 'text-red-400' : row.risk >= 50 ? 'text-yellow-400' : 'text-green-400'}`}>
                        {row.risk}
                      </span>
                    );
                  case 'actions':
                    return (
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => navigate(`/attack-paths/edges/${row.id}`)}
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
              emptyMessage="No edges found"
              loading={edgesLoading}
            />
          </div>
        </>
      )}

      <div className="fixed bottom-4 right-4 z-50">
        <button
          onClick={() => findPaths.mutate({})}
          disabled={findPaths.isPending}
          className="btn-primary rounded-full p-4 shadow-lg"
          title="Find Attack Paths"
        >
          <Target className="w-6 h-6" />
        </button>
      </div>
    </div>
  );
}

export default AttackPaths;