import { useState } from 'react';
import { Share2 } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

const EXAMPLE_GRAPH = JSON.stringify(
  {
    nodes: [
      { id: 'user:alice', type: 'User', name: 'alice' },
      { id: 'role:admin', type: 'Role', name: 'admin' },
      { id: 'bucket:data', type: 'S3Bucket', name: 'data' },
    ],
    edges: [
      { source: 'user:alice', target: 'role:admin', type: 'HAS_ROLE' },
      { source: 'role:admin', target: 'bucket:data', type: 'CAN_READ' },
    ],
  },
  null,
  2
);

export function Graph() {
  const { hasRole } = useAuthStore();
  const canAdmin = hasRole('admin');
  const { data: summary, reload: reloadSummary } = useApiData(() => api.getGraphSummary(), []);
  const { data: nodesData, reload: reloadNodes } = useApiData(() => api.getGraphNodes(100), []);
  const { data: edgesData, reload: reloadEdges } = useApiData(() => api.getGraphEdges(100), []);
  const [nodeId, setNodeId] = useState('');
  const [lookup, setLookup] = useState('');
  const [graphJson, setGraphJson] = useState(EXAMPLE_GRAPH);
  const [analysis, setAnalysis] = useState('');
  const [busy, setBusy] = useState(false);

  const summaryObj = summary || {};
  const nodes: any[] = nodesData?.nodes || [];
  const edges: any[] = edgesData?.edges || [];

  const refresh = () => {
    reloadSummary();
    reloadNodes();
    reloadEdges();
  };

  const parseGraph = (): Record<string, any> | null => {
    try {
      return JSON.parse(graphJson || '{}');
    } catch {
      toast.error('Graph payload must be valid JSON');
      return null;
    }
  };

  const lineage = async () => {
    if (!nodeId.trim()) {
      toast.error('Enter a node ID');
      return;
    }
    setBusy(true);
    try {
      const res = await api.getGraphLineage(nodeId.trim());
      setLookup(JSON.stringify(res, null, 2).slice(0, 1200));
      toast.success('Lineage loaded');
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const impact = async () => {
    if (!nodeId.trim()) {
      toast.error('Enter a node ID');
      return;
    }
    setBusy(true);
    try {
      const res = await api.getGraphImpact(nodeId.trim());
      setLookup(`Impacted nodes: ${JSON.stringify(res.impacted || [], null, 2).slice(0, 1200)}`);
      toast.success('Impact radius loaded');
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const analyze = async (kind: 'ciem' | 'kspm') => {
    const payload = parseGraph();
    if (!payload) return;
    setBusy(true);
    setAnalysis('');
    try {
      const res = kind === 'ciem' ? await api.analyzeCiem(payload) : await api.analyzeKspm(payload);
      setAnalysis(`${kind.toUpperCase()}: ${res.total || 0} finding(s). ${res.note || ''} ${JSON.stringify((res.findings || []).slice(0, 5))}`);
      toast.success(`${kind.toUpperCase()} analysis complete (${res.total || 0} findings)`);
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const importGraph = async () => {
    if (!canAdmin) {
      toast.error('Admin role required to import graph data');
      return;
    }
    const payload = parseGraph();
    if (!payload) return;
    setBusy(true);
    try {
      const res = await api.importGraph({ data: payload });
      toast.success(`Graph import: ${res.status || 'ok'}`);
      refresh();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const fmtMap = (value: any) =>
    Object.entries(value || {})
      .map(([k, v]) => `${k}:${v}`)
      .join(' ') || '-';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">Security Graph &amp; CIEM</h1>
          <p className="page-subtitle">Nodes, edges, data lineage, impact radius, and explicit-payload CIEM/KSPM analysis.</p>
        </div>
        <button className="btn-secondary" onClick={refresh}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="card p-3">
          <p className="section-label">Nodes</p>
          <p className="text-lg font-semibold text-dark-text">{summaryObj.nodes ?? 0}</p>
          <p className="text-[10px] text-dark-muted">backend: {summaryObj.backend || '-'}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Edges</p>
          <p className="text-lg font-semibold text-dark-text">{summaryObj.edges ?? 0}</p>
        </div>
        <div className="card p-3 min-w-0">
          <p className="section-label">Node Types</p>
          <p className="text-xs text-dark-text break-words">{fmtMap(summaryObj.node_types)}</p>
        </div>
        <div className="card p-3 min-w-0">
          <p className="section-label">Edge Types</p>
          <p className="text-xs text-dark-text break-words">{fmtMap(summaryObj.edge_types)}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Share2 className="w-3.5 h-3.5 text-primary-400" /> Nodes</h2>
            <span className="text-[10px] text-dark-muted">{nodes.length} shown</span>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>ID</th><th>Type</th><th>Properties</th></tr></thead>
              <tbody>
                {nodes.length === 0 ? (
                  <tr><td colSpan={3} className="text-center text-dark-muted py-5">Graph is empty. Import a graph JSON or add nodes via the API.</td></tr>
                ) : nodes.slice(0, 30).map((n) => (
                  <tr key={n.id}>
                    <td className="font-mono text-[11px]">{n.id || '-'}</td>
                    <td>{n.type || '-'}</td>
                    <td className="text-dark-muted truncate max-w-[240px]">{JSON.stringify(n.properties || {}).slice(0, 80)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm">Edges</h2>
            <span className="text-[10px] text-dark-muted">{edges.length} shown</span>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Source</th><th>Target</th><th>Type</th></tr></thead>
              <tbody>
                {edges.length === 0 ? (
                  <tr><td colSpan={3} className="text-center text-dark-muted py-5">No edges.</td></tr>
                ) : edges.slice(0, 30).map((e, i) => (
                  <tr key={`${e.source}-${e.target}-${i}`}>
                    <td className="font-mono text-[11px]">{e.source || '-'}</td>
                    <td className="font-mono text-[11px]">{e.target || '-'}</td>
                    <td>{e.type || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">Lineage &amp; impact lookup</h2>
        <div className="flex flex-wrap gap-2">
          <input
            className="input flex-1 min-w-[200px]"
            placeholder="Node ID (e.g. user:alice)"
            value={nodeId}
            onChange={(e) => setNodeId(e.target.value)} aria-label="Node ID (e.g. user:alice)" />
          <button className="btn-secondary" onClick={lineage} disabled={busy}>Lineage</button>
          <button className="btn-secondary" onClick={impact} disabled={busy}>Impact radius</button>
        </div>
        {lookup && (
          <pre className="p-2.5 rounded-lg bg-dark-bg border border-dark-border text-[11px] overflow-x-auto max-h-56">{lookup}</pre>
        )}
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm">CIEM / KSPM analyze (explicit graph payload)</h2>
        <textarea
          className="input h-36 font-mono text-[11px]"
          value={graphJson}
          onChange={(e) => setGraphJson(e.target.value)}
          aria-label="Graph JSON"
        />
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-secondary" onClick={() => analyze('ciem')} disabled={busy}>Analyze CIEM</button>
          <button className="btn-secondary" onClick={() => analyze('kspm')} disabled={busy}>Analyze KSPM</button>
          {canAdmin ? (
            <button className="btn-primary" onClick={importGraph} disabled={busy}>Import graph (admin)</button>
          ) : (
            <span className="text-[10px] text-dark-muted">Admin role required to import graph data.</span>
          )}
        </div>
        <p className="text-[11px] text-dark-muted">
          Analysis uses only the graph supplied here; no cloud or cluster credentials are assumed. Empty graph returns zero findings.
        </p>
        {analysis && <p className="text-[11px] text-dark-muted break-words">{analysis}</p>}
      </div>
    </div>
  );
}

export default Graph;
