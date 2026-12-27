import { useState } from 'react';
import { Search } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function Vector() {
  const { hasRole } = useAuthStore();
  const canWrite = hasRole('analyst');
  const { data, reload, error } = useApiData(() => api.getVectorCollections(), []);
  const [query, setQuery] = useState('');
  const [collection, setCollection] = useState('');
  const [results, setResults] = useState<any[]>([]);
  const [docContent, setDocContent] = useState('');
  const [docId, setDocId] = useState('');
  const [docCollection, setDocCollection] = useState('default');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const collections: any[] = data?.collections || [];

  const search = async () => {
    if (!query.trim()) {
      toast.error('Enter a search query');
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, any> = { query: query.trim(), k: 10 };
      if (collection.trim()) body.collection = collection.trim();
      const res = await api.vectorSearch(body);
      setResults(res.results || []);
      toast.success(`Vector search complete (${res.total || 0} results)`);
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const indexDoc = async () => {
    if (!canWrite) {
      toast.error('Analyst role required to index documents');
      return;
    }
    if (!docContent.trim()) {
      toast.error('Enter content to index');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.vectorIndex({
        content: docContent,
        id: docId.trim() || undefined,
        collection: docCollection.trim() || 'default',
      });
      setMessage(`Indexed ${res.id} in ${res.collection}`);
      toast.success('Document indexed');
      setDocContent('');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const indexFindings = async () => {
    if (!canWrite) {
      toast.error('Analyst role required to index findings');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.vectorIndexFindings(200);
      setMessage(`Indexed ${res.indexed} of ${res.requested} findings.`);
      toast.success(`Indexed ${res.indexed} findings`);
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">Vector Search</h1>
          <p className="page-subtitle">Index findings and documents, then run bounded top-k search across collections.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      {error && <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="card p-3">
          <p className="section-label">Collections</p>
          <p className="text-lg font-semibold text-dark-text">{collections.length}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Embedding backend</p>
          <p className="text-sm font-semibold text-dark-text truncate" title={data?.embedding_backend}>{data?.embedding_backend || '-'}</p>
          <p className="text-[10px] text-dark-muted">{data?.index_backend || '-'}</p>
        </div>
        <div className="card p-3 col-span-2">
          <p className="section-label">Note</p>
          <p className="text-[11px] text-dark-muted">{data?.note || 'Embedding backend status unavailable.'}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Search className="w-3.5 h-3.5 text-primary-400" /> Search</h2>
          <div className="flex flex-wrap gap-2">
            <input
              className="input flex-1 min-w-[180px]"
              placeholder="Query (e.g. aws secret)"
              value={query}
              onChange={(e) => setQuery(e.target.value)} aria-label="Query (e.g. aws secret)" />
            <input
              className="input w-40"
              placeholder="Collection (optional)"
              value={collection}
              onChange={(e) => setCollection(e.target.value)} aria-label="Collection (optional)" />
            <button className="btn-primary" onClick={search} disabled={busy}>Search</button>
          </div>
          {results.length > 0 ? (
            <div className="table-container">
              <table className="table">
                <thead><tr><th>Score</th><th>Document</th><th>Content</th></tr></thead>
                <tbody>
                  {results.map((r) => (
                    <tr key={r.id}>
                      <td>{Number(r.score ?? 0).toFixed(4)}</td>
                      <td className="font-mono text-[10px]">{r.id || '-'}</td>
                      <td className="text-dark-muted text-[11px]">{String(r.content || '').slice(0, 120)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-[11px] text-dark-muted">No results yet. Enter a query and search.</p>
          )}
        </div>

        <div className="card p-4 space-y-2">
          <h2 className="font-semibold text-dark-text text-sm">Index content</h2>
          <textarea
            className="input h-20 text-xs"
            placeholder="Document content to index"
            value={docContent}
            onChange={(e) => setDocContent(e.target.value)} aria-label="Document content to index" />
          <div className="flex flex-wrap gap-2">
            <input className="input flex-1 min-w-[140px]" placeholder="Document ID (optional)" value={docId} onChange={(e) => setDocId(e.target.value)} aria-label="Document ID (optional)" />
            <input className="input w-36" placeholder="Collection (default)" value={docCollection} onChange={(e) => setDocCollection(e.target.value)} aria-label="Collection (default)" />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn-secondary" onClick={indexDoc} disabled={!canWrite || busy}>Index document</button>
            <button className="btn-primary" onClick={indexFindings} disabled={!canWrite || busy}>Index findings</button>
            {!canWrite && <span className="text-[10px] text-dark-muted">Analyst role required to index.</span>}
          </div>
          {message && <p className="text-[11px] text-dark-muted">{message}</p>}
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm">Collections</h2>
          <span className="text-[10px] text-dark-muted">{collections.length} collection(s)</span>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Collection</th><th>Description</th><th>Documents</th></tr></thead>
            <tbody>
              {collections.length === 0 ? (
                <tr><td colSpan={3} className="text-center text-dark-muted py-5">No collections yet. Index findings or a document to create the first collection.</td></tr>
              ) : collections.map((c) => (
                <tr key={c.name}>
                  <td className="font-mono text-[11px]">{c.name || '-'}</td>
                  <td className="text-dark-muted">{c.description || '-'}</td>
                  <td>{c.document_count ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Vector;
