import { useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeft, AlertCircle, AlertTriangle, CheckCircle, X, Copy, Download, GitBranch, FileText, Clock, MapPin, Hash, Tag, Shield, Search, ChevronRight } from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { formatRelativeTime, formatSeverity, getSeverityColor, SEVERITY_COLORS } from '../../types';
import { api } from '../../api/client';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';

const STATUS_COLORS = {
  new: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
  triaged: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
  investigating: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  remediated: 'bg-green-500/20 text-green-400 border-green-500/30',
  false_positive: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  risk_accepted: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
};

export function FindingDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [status, setStatus] = useState<string>('');

  const { data: finding, isLoading, error, refetch } = useQuery({
    queryKey: ['finding', id],
    queryFn: () => api.get(`/findings/${id}`),
    enabled: !!id,
    retry: 1,
  });

  const updateStatus = async (newStatus: string) => {
    try {
      await api.patch(`/findings/${id}`, { status: newStatus });
      toast.success(`Status updated to ${newStatus}`);
      refetch();
    } catch (error: any) {
      toast.error(error.message || 'Failed to update status');
    }
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    toast.success(`${label} copied to clipboard`);
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  if (error || !finding) {
    return (
      <div className="card p-6 text-center">
        <AlertCircle className="w-12 h-12 text-red-400 mx-auto mb-4" />
        <h3 className="text-lg font-medium text-dark-text mb-2">Finding not found</h3>
        <p className="text-dark-muted mb-4">The finding you're looking for doesn't exist or has been removed.</p>
        <Link to="/findings" className="btn-primary inline-flex">Back to Findings</Link>
      </div>
    );
  }

  const f = finding;
  const severityColor = getSeverityColor(f.severity as any);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Link to="/findings" className="p-2 rounded-lg hover:bg-dark-border transition-colors">
            <ArrowLeft className="w-5 h-5 text-dark-muted" />
          </Link>
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-2xl font-bold text-dark-text">{f.rule_name}</h1>
              <span className={`badge ${formatSeverity(f.severity).toLowerCase()}`}>
                {formatSeverity(f.severity)}
              </span>
            </div>
            <p className="text-dark-muted mt-1">{f.category} • {f.scanner}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetch()} className="btn-secondary">
            <RefreshCw className="w-4 h-4 mr-2" /> Refresh
          </button>
          <div className="dropdown">
            <button className="p-2 rounded hover:bg-dark-border transition-colors" title="More actions">
              <MoreVertical className="w-5 h-5 text-dark-muted" />
            </button>
            <div className="dropdown-menu">
              <button className="dropdown-item" onClick={() => copyToClipboard(f.finding_id, 'Finding ID')}>
                <Copy className="w-4 h-4 mr-2" /> Copy Finding ID
              </button>
              <button className="dropdown-item" onClick={() => copyToClipboard(f.commit_sha, 'Commit SHA')}>
                <GitBranch className="w-4 h-4 mr-2" /> Copy Commit SHA
              </button>
              <div className="dropdown-divider" />
              <button className="dropdown-item text-red-400" onClick={() => handleBulkAction('delete')}>
                <Trash2 className="w-4 h-4 mr-2" /> Delete
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main Panel */}
        <div className="lg:col-span-2 space-y-6">
          {/* Evidence */}
          <div className="card">
            <div className="p-6 border-b border-dark-border flex items-center justify-between">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <FileText className="w-5 h-5" />
                Evidence
              </h3>
              <button
                onClick={() => copyToClipboard(f.evidence || f.evidence_redacted || '', 'Evidence')}
                className="btn-secondary text-sm"
              >
                <Copy className="w-4 h-4 mr-1" /> Copy
              </button>
            </div>
            <div className="p-6">
              <div className="bg-dark-bg rounded-lg p-4 font-mono text-sm overflow-x-auto max-h-96 overflow-y-auto border border-dark-border rounded-lg">
                <pre className="text-dark-text whitespace-pre-wrap break-words">{f.evidence || f.evidence_redacted || 'No evidence available'}</pre>
              </div>
            </div>
          </div>

          {/* Details */}
          <div className="card">
            <div className="p-6 border-b border-dark-border">
              <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                <Tag className="w-5 h-5" />
                Details
              </h3>
            </div>
            <div className="p-6">
              <dl className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Finding ID</dt>
                  <dd className="font-mono text-sm text-dark-text break-all">{f.finding_id}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Rule ID</dt>
                  <dd className="font-mono text-sm text-dark-text break-all">{f.rule_id}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Category</dt>
                  <dd className="font-medium text-dark-text">{f.category}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Scanner</dt>
                  <dd className="font-medium text-dark-text">{f.scanner}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">File Path</dt>
                  <dd className="font-mono text-sm text-dark-text break-all">{f.file_path}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Line Number</dt>
                  <dd className="font-mono text-sm text-dark-text">{f.line_number}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Commit SHA</dt>
                  <dd className="font-mono text-sm text-dark-text break-all">{f.commit_sha}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Repository</dt>
                  <dd className="font-medium text-dark-text">{f.repo}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Branch</dt>
                  <dd className="font-medium text-dark-text">{f.branch}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Status</dt>
                  <dd>
                    <select
                      value={f.status}
                      onChange={e => updateStatus(e.target.value)}
                      className={`input w-full appearance-none ${STATUS_COLORS[f.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}
                    >
                      <option value="new">New</option>
                      <option value="triaged">Triaged</option>
                      <option value="investigating">Investigating</option>
                      <option value="remediated">Remediated</option>
                      <option value="false_positive">False Positive</option>
                      <option value="risk_accepted">Risk Accepted</option>
                    </select>
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">First Seen</dt>
                  <dd className="text-sm text-dark-text">{formatRelativeTime(f.first_seen_at)}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Last Seen</dt>
                  <dd className="text-sm text-dark-text">{formatRelativeTime(f.last_seen_at)}</dd>
                </div>
                <div>
                  <dt className="text-sm text-dark-muted mb-1">Risk Score</dt>
                  <dd className="font-bold text-dark-text">{f.risk_score}</dd>
                </div>
              </dl>
            </div>
          </div>

          {/* Metadata */}
          {f.metadata && Object.keys(f.metadata).length > 0 && (
            <div className="card">
              <div className="p-6 border-b border-dark-border">
                <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                  <Shield className="w-5 h-5" />
                  Metadata
                </h3>
              </div>
              <div className="p-6">
                <div className="bg-dark-bg rounded-lg p-4 font-mono text-sm overflow-x-auto max-h-64 overflow-y-auto border border-dark-border rounded-lg">
                  <pre className="text-dark-text whitespace-pre-wrap break-words">{JSON.stringify(f.metadata, null, 2)}</pre>
                </div>
              </div>
            </div>
          )}

          {/* Remediation */}
          {f.remediation && (
            <div className="card">
              <div className="p-6 border-b border-dark-border">
                <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                  <Shield className="w-5 h-5 text-green-400" />
                  Remediation
                </h3>
              </div>
              <div className="p-6">
                <div className="prose prose-dark max-w-none">
                  {f.remediation}
                </div>
              </div>
            </div>
          )}

          {/* Correlations */}
          {f.correlations && f.correlations.length > 0 && (
            <div className="card">
              <div className="p-6 border-b border-dark-border">
                <h3 className="text-lg font-semibold text-dark-text flex items-center gap-2">
                  <Link className="w-5 h-5" />
                  Correlated Findings ({f.correlations.length})
                </h3>
              </div>
              <div className="p-6">
                <div className="space-y-2">
                  {f.correlations.slice(0, 5).map((corrId: string, i: number) => (
                    <button
                      key={i}
                      className="w-full flex items-center justify-between p-3 bg-dark-bg/50 rounded-lg hover:bg-dark-card/50 transition-colors text-left"
                    >
                      <span className="font-mono text-sm text-dark-text">{corrId}</span>
                      <ChevronRight className="w-4 h-4 text-dark-muted" />
                    </button>
                  ))}
                  {f.correlations.length > 5 && (
                    <button className="btn-secondary w-full mt-2 text-sm">
                      View all {f.correlations.length} correlations
                    </button>
                  )}
              </div>
            </div>
          )}
        </div>

        {/* Sidebar */}
        <div className="space-y-6">
          {/* Quick Actions */}
          <div className="card">
            <div className="p-6 border-b border-dark-border">
              <h3 className="text-lg font-semibold text-dark-text">Actions</h3>
            </div>
            <div className="p-6 space-y-3">
              <button
                onClick={() => updateStatus('triaged')}
                disabled={f.status === 'triaged'}
                className="btn-secondary w-full justify-start gap-3 p-3"
              >
                <AlertTriangle className="w-5 h-5 text-yellow-400" />
                <div>
                  <p className="font-medium text-dark-text">Mark as Triaged</p>
                  <p className="text-sm text-dark-muted">Mark finding as reviewed</p>
                </div>
              </button>
              <button
                onClick={() => updateStatus('investigating')}
                disabled={f.status === 'investigating'}
                className="btn-secondary w-full justify-start gap-3 p-3"
              >
                <AlertCircle className="w-5 h-5 text-orange-400" />
                <div>
                  <p className="font-medium text-dark-text">Mark as Investigating</p>
                  <p className="text-sm text-dark-muted">Start investigation</p>
                </div>
              </button>
              <button
                onClick={() => updateStatus('remediated')}
                disabled={f.status === 'remediated'}
                className="btn-secondary w-full justify-start gap-3 p-3"
              >
                <CheckCircle className="w-5 h-5 text-green-400" />
                <div>
                  <p className="font-medium text-dark-text">Mark as Remediated</p>
                  <p className="text-sm text-dark-muted">Issue has been fixed</p>
                </div>
              </button>
              <button
                onClick={() => updateStatus('false_positive')}
                disabled={f.status === 'false_positive'}
                className="btn-secondary w-full justify-start gap-3 p-3"
              >
                <X className="w-5 h-5 text-gray-400" />
                <div>
                  <p className="font-medium text-dark-text">Mark as False Positive</p>
                  <p className="text-sm text-dark-muted">Not a real issue</p>
                </div>
              </button>
              <button
                onClick={() => updateStatus('risk_accepted')}
                disabled={f.status === 'risk_accepted'}
                className="btn-secondary w-full justify-start gap-3 p-3"
              >
                <Flag className="w-5 h-5 text-yellow-400" />
                <div>
                  <p className="font-medium text-dark-text">Risk Accepted</p>
                  <p className="text-sm text-dark-muted">Accept risk with documentation</p>
                </div>
              </button>
            </div>
          </div>

          {/* Related Info */}
          <div className="card">
            <div className="p-6 border-b border-dark-border">
              <h3 className="text-lg font-semibold text-dark-text">Related Information</h3>
            </div>
            <div className="p-6 space-y-4">
              <div className="flex items-center justify-between p-3 bg-dark-bg/50 rounded-lg">
                <div className="flex items-center gap-3">
                  <GitBranch className="w-5 h-5 text-primary-400" />
                  <div>
                    <p className="font-medium text-dark-text">Commit</p>
                    <p className="text-sm text-dark-muted">{f.commit_sha.slice(0, 12)}</p>
                  </div>
                </div>
                <button className="btn-secondary text-sm" onClick={() => copyToClipboard(f.commit_sha, 'Commit SHA')}>
                  Copy
                </button>
              </div>
              <div className="flex items-center justify-between p-3 bg-dark-bg/50 rounded-lg">
                <div className="flex items-center gap-3">
                  <MapPin className="w-5 h-5 text-primary-400" />
                  <div>
                    <p className="font-medium text-dark-text">File Location</p>
                    <p className="text-sm text-dark-muted">{f.file_path}:{f.line_number}</p>
                  </div>
                </div>
              </div>
              <div className="flex items-center justify-between p-3 bg-dark-bg/50 rounded-lg">
                <div className="flex items-center gap-3">
                  <Search className="w-5 h-5 text-primary-400" />
                  <div>
                    <p className="font-medium text-dark-text">Rule</p>
                    <p className="text-sm text-dark-muted">{f.rule_id}</p>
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

export default FindingDetail;