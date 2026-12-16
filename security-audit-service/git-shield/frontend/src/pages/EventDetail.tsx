import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, Copy, ExternalLink, Globe, User, AlertTriangle, Shield, Clock, Hash, Terminal } from 'lucide-react';
import { formatDistanceToNow, format } from 'date-fns';
import { api } from '@/services/api';
import { useAlerts } from '@/context/AlertContext';
import type { WebhookEvent } from '@/types';

export function EventDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { showToast } = useAlerts();
  const [event, setEvent] = useState<WebhookEvent | null>(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    const fetchEvent = async () => {
      try {
        const data = await api.getEvent(id);
        setEvent(data);
      } catch (err) {
        showToast('error', 'Failed to load event');
        navigate('/events');
      } finally {
        setLoading(false);
      }
    };
    fetchEvent();
  }, [id, navigate, showToast]);

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopied(label);
    setTimeout(() => setCopied(null), 2000);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner w-8 h-8 border-3" />
      </div>
    );
  }

  if (!event) return null;

  const actionIcons: Record<string, React.ReactNode> = {
    push: <Globe className="w-4 h-4" />,
    force_push: <AlertTriangle className="w-4 h-4" />,
    fork: <Globe className="w-4 h-4" />,
    pull_request: <Shield className="w-4 h-4" />,
    create: <Hash className="w-4 h-4" />,
    delete: <AlertTriangle className="w-4 h-4" />,
    release: <Hash className="w-4 h-4" />,
    member: <User className="w-4 h-4" />,
    public: <Globe className="w-4 h-4" />,
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <button className="btn-ghost" onClick={() => navigate('/events')}>
            <ArrowLeft className="w-5 h-5" />
          </button>
          <div>
            <div className="flex items-center gap-3">
              <span className={`p-2 rounded-lg bg-opacity-10 ${{
                push: 'text-info bg-info-dim',
                force_push: 'text-danger bg-danger-dim',
                fork: 'text-warning bg-warning-dim',
                pull_request: 'text-success bg-success-dim',
                create: 'text-info bg-info-dim',
                delete: 'text-danger bg-danger-dim',
                release: 'text-success bg-success-dim',
                member: 'text-warning bg-warning-dim',
                public: 'text-danger bg-danger-dim',
              }[event.action] || 'text-info bg-info-dim'}`}>
                {actionIcons[event.action] || <Terminal className="w-5 h-5" />}
              </span>
              <div>
                <h1 className="text-2xl font-semibold capitalize">{event.action.replace('_', ' ')}</h1>
                <p className="text-fg-secondary text-sm">
                  {formatDistanceToNow(new Date(event.timestamp), { addSuffix: true })}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-4 mt-2 text-sm text-fg-secondary flex-wrap">
              <span className="flex items-center gap-1">
                <User className="w-4 h-4" />
                @{event.actor.login}
              </span>
              <span className="flex items-center gap-1">
                <Globe className="w-4 h-4" />
                {event.repo.full_name}
              </span>
              <span className="flex items-center gap-1">
                <Hash className="w-4 h-4" />
                {event.ref?.replace('refs/heads/', '') || event.commit_sha?.slice(0, 8) || '—'}
              </span>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {event.commit_sha && (
            <a
              href={`https://github.com/${event.repo.full_name}/commit/${event.commit_sha}`}
              target="_blank"
              rel="noopener noreferrer"
              className="btn-secondary btn-sm"
            >
              <ExternalLink className="w-4 h-4" />
              View on GitHub
            </a>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <Terminal className="w-5 h-5" />
              Event Payload
            </h3>
            <div className="relative">
              <pre className="bg-bg-tertiary p-4 rounded-lg overflow-x-auto text-sm font-mono max-h-96 overflow-y-auto">
                {JSON.stringify(event, null, 2)}
              </pre>
              <button
                className="absolute top-4 right-4 btn-ghost btn-sm"
                onClick={() => copyToClipboard(JSON.stringify(event, null, 2), 'payload')}
              >
                {copied === 'payload' ? (
                  <>
                    <span className="text-success">Copied!</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-4 h-4" />
                    <span className="ml-1">Copy JSON</span>
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <Clock className="w-5 h-5" />
              Timeline
            </h3>
            <div className="space-y-4">
              <div className="flex items-start gap-4">
                <div className="flex flex-col items-center">
                  <div className="w-3 h-3 rounded-full bg-accent" />
                  <div className="w-0.5 h-8 bg-border mt-1" />
                </div>
                <div>
                  <p className="text-sm text-fg-secondary">Event Received</p>
                  <p className="font-medium">{format(new Date(event.timestamp), 'PPpp')}</p>
                </div>
              </div>
              {event.ip_info && !event.ip_info.private && (
                <div className="flex items-start gap-4">
                  <div className="flex flex-col items-center">
                    <div className="w-3 h-3 rounded-full bg-info" />
                    <div className="w-0.5 h-8 bg-border mt-1" />
                  </div>
                  <div>
                    <p className="text-sm text-fg-secondary">IP Enriched</p>
                    <p className="font-medium">
                      {event.ip_info.city}, {event.ip_info.region}, {event.ip_info.country}
                    </p>
                    <p className="text-xs text-fg-secondary">{event.ip_info.org}</p>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="space-y-6">
          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5" />
              Event Details
            </h3>
            <dl className="space-y-4">
              <div className="grid grid-cols-2 gap-2">
                <dt className="text-fg-secondary text-sm">Event ID</dt>
                <dd className="font-mono text-sm truncate">
                  <button
                    className="flex items-center gap-1 hover:text-accent"
                    onClick={() => copyToClipboard(event.id, 'id')}
                  >
                    {event.id}
                    {copied === 'id' && <span className="text-success text-xs">Copied</span>}
                  </button>
                </dd>
                <dt className="text-fg-secondary text-sm">Action</dt>
                <dd className="capitalize">{event.action.replace('_', ' ')}</dd>
                <dt className="text-fg-secondary text-sm">Repository</dt>
                <dd className="truncate">{event.repo.full_name}</dd>
                <dt className="text-fg-secondary text-sm">Actor</dt>
                <dd>@{event.actor.login} ({event.actor.id})</dd>
                <dt className="text-fg-secondary text-sm">Timestamp</dt>
                <dd>{format(new Date(event.timestamp), 'PPpp')}</dd>
                <dt className="text-fg-secondary text-sm">IP Address</dt>
                <dd className="font-mono">{event.ip_address}</dd>
                {event.ref && (
                  <>
                    <dt className="text-fg-secondary text-sm">Ref</dt>
                    <dd className="font-mono text-sm">{event.ref}</dd>
                  </>
                )}
                {event.commit_sha && (
                  <>
                    <dt className="text-fg-secondary text-sm">Commit</dt>
                    <dd className="font-mono text-sm flex items-center gap-1">
                      {event.commit_sha.slice(0, 8)}
                      <button
                        className="btn-ghost btn-sm"
                        onClick={() => copyToClipboard(event.commit_sha!, 'commit')}
                      >
                        <Copy className="w-3 h-3" />
                      </button>
                    </dd>
                  </>
                )}
                {event.forced && (
                  <>
                    <dt className="text-fg-secondary text-sm">Forced</dt>
                    <dd><span className="badge badge-crit">YES</span></dd>
                  </>
                )}
                {event.files_changed !== undefined && (
                  <>
                    <dt className="text-fg-secondary text-sm">Files Changed</dt>
                    <dd>{event.files_changed}</dd>
                  </>
                )}
              </div>
            </dl>
          </div>

          {event.ip_info && (
            <div className="card p-6">
              <h3 className="font-semibold mb-4 flex items-center gap-2">
                <Globe className="w-5 h-5" />
                IP Information
              </h3>
              <dl className="space-y-3">
                {event.ip_info.private ? (
                  <div className="text-center py-4 text-fg-secondary">
                    Private IP - No enrichment available
                  </div>
                ) : (
                  <>
                    <div className="grid grid-cols-2 gap-2">
                      <dt className="text-fg-secondary text-sm">City</dt>
                      <dd>{event.ip_info.city || '—'}</dd>
                      <dt className="text-fg-secondary text-sm">Region</dt>
                      <dd>{event.ip_info.region || '—'}</dd>
                      <dt className="text-fg-secondary text-sm">Country</dt>
                      <dd>{event.ip_info.country || '—'}</dd>
                      <dt className="text-fg-secondary text-sm">ISP / Org</dt>
                      <dd>{event.ip_info.org || '—'}</dd>
                      <dt className="text-fg-secondary text-sm">Location</dt>
                      <dd>{event.ip_info.loc || '—'}</dd>
                      <dt className="text-fg-secondary text-sm">Timezone</dt>
                      <dd>{event.ip_info.timezone || '—'}</dd>
                    </div>
                  </>
                )}
              </dl>
            </div>
          )}

          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <User className="w-5 h-5" />
              Actor Details
            </h3>
            <dl className="space-y-3">
              <div className="grid grid-cols-2 gap-2">
                <dt className="text-fg-secondary text-sm">Login</dt>
                <dd className="font-medium">@{event.actor.login}</dd>
                <dt className="text-fg-secondary text-sm">ID</dt>
                <dd className="font-mono">{event.actor.id}</dd>
                {event.actor.email && (
                  <>
                    <dt className="text-fg-secondary text-sm">Email</dt>
                    <dd>{event.actor.email}</dd>
                  </>
                )}
                {event.actor.created_at && (
                  <>
                    <dt className="text-fg-secondary text-sm">Account Created</dt>
                    <dd>{format(new Date(event.actor.created_at), 'PPP')}</dd>
                  </>
                )}
              </div>
            </dl>
          </div>
        </div>
      </div>
    </div>
  );
}