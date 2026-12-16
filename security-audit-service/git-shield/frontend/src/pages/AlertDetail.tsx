import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, Copy, CheckCircle, Clock, Shield, AlertTriangle, Bell, Hash, Terminal } from 'lucide-react';
import { formatDistanceToNow, format } from 'date-fns';
import { api } from '@/services/api';
import { useAlerts } from '@/context/AlertContext';
import type { Alert } from '@/types';

const severityConfig = {
  LOW: { label: 'LOW', class: 'badge-low', icon: <Bell className="w-5 h-5" /> },
  MED: { label: 'MED', class: 'badge-med', icon: <Shield className="w-5 h-5" /> },
  HIGH: { label: 'HIGH', class: 'badge-high', icon: <AlertTriangle className="w-5 h-5" /> },
  CRIT: { label: 'CRIT', class: 'badge-crit', icon: <AlertTriangle className="w-5 h-5" /> },
};

export function AlertDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { showToast } = useAlerts();
  const [alert, setAlert] = useState<Alert | null>(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    const fetchAlert = async () => {
      try {
        const data = await api.getAlert(id);
        setAlert(data);
      } catch (err) {
        showToast('error', 'Failed to load alert');
        navigate('/alerts');
      } finally {
        setLoading(false);
      }
    };
    fetchAlert();
  }, [id, navigate, showToast]);

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopied(label);
    setTimeout(() => setCopied(null), 2000);
  };

  const handleAcknowledge = async () => {
    if (!alert) return;
    try {
      await api.acknowledgeAlert(alert.id, 'current_user');
      showToast('success', 'Alert acknowledged');
      const updated = await api.getAlert(alert.id);
      setAlert(updated);
    } catch (err) {
      showToast('error', 'Failed to acknowledge alert');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner w-8 h-8 border-3" />
      </div>
    );
  }

  if (!alert) return null;

  const config = severityConfig[alert.severity];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <button className="btn-ghost" onClick={() => navigate('/alerts')}>
            <ArrowLeft className="w-5 h-5" />
          </button>
          <div>
            <div className="flex items-center gap-3">
              <span className={`p-2 rounded-lg bg-opacity-10 ${config.class}`}>
                {config.icon}
              </span>
              <div>
                <h1 className="text-2xl font-semibold">Alert Details</h1>
                <p className="text-fg-secondary text-sm">
                  {formatDistanceToNow(new Date(alert.created_at), { addSuffix: true })}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-4 mt-2">
              <span className={config.class}>{config.label}</span>
              {alert.acknowledged && (
                <span className="badge badge-success flex items-center gap-1">
                  <CheckCircle className="w-3 h-3" />
                  Acknowledged
                </span>
              )}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {alert.acknowledged ? null : (
            <button className="btn-primary" onClick={handleAcknowledge}>
              <CheckCircle className="w-4 h-4" />
              Acknowledge
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <Bell className="w-5 h-5" />
              Alert Message
            </h3>
            <div className="bg-bg-tertiary p-4 rounded-lg font-mono text-sm whitespace-pre-wrap border border-border">
              {alert.message}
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
                  <div className={`w-3 h-3 rounded-full ${config.class.replace('badge-', 'bg-').replace(' bg-opacity-10', '')}`} />
                  <div className="w-0.5 h-8 bg-border mt-1" />
                </div>
                <div>
                  <p className="text-sm text-fg-secondary">Alert Created</p>
                  <p className="font-medium">{format(new Date(alert.created_at), 'PPpp')}</p>
                </div>
              </div>
              {alert.acknowledged && alert.acknowledged_at && (
                <div className="flex items-start gap-4">
                  <div className="flex flex-col items-center">
                    <div className="w-3 h-3 rounded-full bg-success" />
                    <div className="w-0.5 h-8 bg-border mt-1" />
                  </div>
                  <div>
                    <p className="text-sm text-fg-secondary">Acknowledged</p>
                    <p className="font-medium">{format(new Date(alert.acknowledged_at), 'PPpp')}</p>
                    <p className="text-xs text-fg-secondary">By: {alert.acknowledged_by}</p>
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
              Alert Info
            </h3>
            <dl className="space-y-4">
              <div className="grid grid-cols-2 gap-2">
                <dt className="text-fg-secondary text-sm">Alert ID</dt>
                <dd className="font-mono text-sm truncate">
                  <button
                    className="flex items-center gap-1 hover:text-accent"
                    onClick={() => copyToClipboard(alert.id, 'id')}
                  >
                    {alert.id}
                    {copied === 'id' && <span className="text-success text-xs">Copied</span>}
                  </button>
                </dd>
                <dt className="text-fg-secondary text-sm">Severity</dt>
                <dd><span className={config.class}>{config.label}</span></dd>
                <dt className="text-fg-secondary text-sm">Rule</dt>
                <dd>{alert.rule_detail}</dd>
                <dt className="text-fg-secondary text-sm">Status</dt>
                <dd>{alert.acknowledged ? 'Acknowledged' : 'Pending'}</dd>
                <dt className="text-fg-secondary text-sm">Created</dt>
                <dd>{format(new Date(alert.created_at), 'PPpp')}</dd>
                {alert.acknowledged && alert.acknowledged_at && (
                  <>
                    <dt className="text-fg-secondary text-sm">Acknowledged</dt>
                    <dd>{format(new Date(alert.acknowledged_at), 'PPpp')}</dd>
                    <dt className="text-fg-secondary text-sm">Acknowledged By</dt>
                    <dd>{alert.acknowledged_by}</dd>
                  </>
                )}
                <dt className="text-fg-secondary text-sm">Event ID</dt>
                <dd className="font-mono text-sm">
                  <button
                    className="flex items-center gap-1 hover:text-accent"
                    onClick={() => copyToClipboard(alert.event_id, 'event_id')}
                  >
                    {alert.event_id}
                    {copied === 'event_id' && <span className="text-success text-xs">Copied</span>}
                  </button>
                </dd>
                <dt className="text-fg-secondary text-sm">Threat ID</dt>
                <dd className="font-mono text-sm">{alert.threat_id}</dd>
              </div>
            </dl>
          </div>

          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <Hash className="w-5 h-5" />
              Deduplication Key
            </h3>
            <div className="bg-bg-tertiary p-3 rounded-lg font-mono text-sm truncate">
              {alert.deduplication_key}
            </div>
          </div>

          <div className="card p-6">
            <h3 className="font-semibold mb-4 flex items-center gap-2">
              <Terminal className="w-5 h-5" />
              Raw Alert Data
            </h3>
            <div className="relative">
              <pre className="bg-bg-tertiary p-4 rounded-lg overflow-x-auto text-sm font-mono max-h-64 overflow-y-auto">
                {JSON.stringify(alert, null, 2)}
              </pre>
              <button
                className="absolute top-4 right-4 btn-ghost btn-sm"
                onClick={() => copyToClipboard(JSON.stringify(alert, null, 2), 'payload')}
              >
                {copied === 'payload' ? (
                  <span className="text-success">Copied!</span>
                ) : (
                  <>
                    <Copy className="w-4 h-4" />
                    <span className="ml-1">Copy JSON</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}