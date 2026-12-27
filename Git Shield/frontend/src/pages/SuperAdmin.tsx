import { useState } from 'react';
import {
  AlertTriangle, CheckCircle2, Globe, LayoutDashboard, Radar, RefreshCw, Server, Shield, XCircle,
} from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';
import { SuperAdminAccess } from './SuperAdminAccess';

interface GatewayService {
  key: string;
  label: string;
  description?: string;
  subdomain?: string;
  host?: string;
  port?: number;
  self_hosted?: boolean;
  enabled?: boolean;
  status?: string;
  detail?: string;
  latency_ms?: number | null;
  icon?: string;
  landing_path?: string;
  subdomain_url?: string;
  direct_url?: string;
}

const ICONS: Record<string, any> = {
  shield: Shield,
  layout: LayoutDashboard,
  radar: Radar,
  globe: Globe,
  server: Server,
};

function StatusIcon({ status }: { status?: string }) {
  if (status === 'online') return <CheckCircle2 className="w-3.5 h-3.5 text-green-400" aria-hidden="true" />;
  if (status === 'degraded') return <AlertTriangle className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />;
  if (status === 'offline') return <XCircle className="w-3.5 h-3.5 text-red-400" aria-hidden="true" />;
  return <Server className="w-3.5 h-3.5 text-dark-muted" aria-hidden="true" />;
}

function statusBadge(status?: string) {
  const map: Record<string, string> = {
    online: 'badge-low',
    degraded: 'badge-medium',
    offline: 'badge-high',
    disabled: 'badge-info',
    not_configured: 'badge-info',
  };
  return (
    <span className={`badge ${map[status || ''] || 'badge-info'}`}>
      {(status || 'unknown').replace(/_/g, ' ')}
    </span>
  );
}

export function SuperAdmin() {
  const { hasRole } = useAuthStore();
  const isAdmin = hasRole('admin');
  const { data, loading, error, reload } = useApiData(
    () => (isAdmin ? api.getGatewayServices() : Promise.resolve({ services: [], total: 0, online: 0, offline: 0 })),
    [isAdmin]
  );
  const { data: config } = useApiData(
    () => (isAdmin ? api.getGatewayConfig() : Promise.resolve(null)),
    [isAdmin]
  );
  const [editing, setEditing] = useState<string | null>(null);
  const [port, setPort] = useState('');
  const [subdomain, setSubdomain] = useState('');
  const [busy, setBusy] = useState(false);

  const services: GatewayService[] = data?.services || [];
  const online = data?.online ?? 0;
  const offline = data?.offline ?? 0;

  const startEdit = (service: GatewayService) => {
    setEditing(service.key);
    setPort(String(service.port || ''));
    setSubdomain(service.subdomain || '');
  };

  const save = async (key: string) => {
    setBusy(true);
    try {
      await api.updateGatewayService(key, {
        port: port ? Number(port) : undefined,
        subdomain: subdomain || undefined,
      });
      toast.success('Service updated');
      setEditing(null);
      reload();
    } catch (err: any) {
      toast.error(err?.message || 'Update failed');
    } finally {
      setBusy(false);
    }
  };

  // The control plane (settings, features, user accounts) is Super Admin only.
  if (!isAdmin) {
    return (
      <div className="card p-4 max-w-xl">
        <h1 className="page-title">Super Admin access required</h1>
        <p className="text-[11px] text-dark-muted mt-1">
          Settings, features and user accounts are managed by the Super Admin only. Sign in with an account that holds the
          <span className="text-primary-400"> admin </span>
          role to open this control plane.
        </p>
        <a className="btn-secondary !text-[11px] !py-1 inline-block mt-3" href="/IRM-dashboard">Back to the dashboard</a>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div>
          <h1 className="page-title">Super Admin</h1>
          <p className="page-subtitle">
            Single-domain dashboard - all workspaces on one origin.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {config?.subdomain_super_admin_url && (
            <a className="btn-secondary !text-[11px] !py-1" href={config.subdomain_super_admin_url} target="_blank" rel="noopener">
              Open control plane
            </a>
          )}
          <button className="btn-secondary !text-[11px] !py-1" onClick={reload} disabled={loading}>
            <RefreshCw className="w-3 h-3 mr-1 inline" /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-2 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-[11px]">{error}</div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
        <div className="card px-3 py-2">
          <p className="text-[9px] uppercase tracking-wider text-dark-muted">Services</p>
          <p className="text-lg font-bold text-dark-text">{data?.total ?? services.length}</p>
        </div>
        <div className="card px-3 py-2">
          <p className="text-[9px] uppercase tracking-wider text-dark-muted">Online</p>
          <p className="text-lg font-bold text-green-400">{online}</p>
        </div>
        <div className="card px-3 py-2">
          <p className="text-[9px] uppercase tracking-wider text-dark-muted">Offline</p>
          <p className="text-lg font-bold text-red-400">{offline}</p>
        </div>
        <div className="card px-3 py-2">
          <p className="text-[9px] uppercase tracking-wider text-dark-muted">HTTP proxy</p>
          <p className="text-lg font-bold text-dark-text">{data?.proxy_enabled ? 'on' : 'off'}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2">
        {services.length === 0 && (
          <p className="text-[11px] text-dark-muted">No services registered.</p>
        )}
        {services.map((service) => {
          const Icon = ICONS[service.icon || 'server'] || Server;
          const isEditing = editing === service.key;
          return (
            <div key={service.key} className="card p-3 flex flex-col gap-2">
              <div className="flex items-start gap-2">
                <div className="p-1.5 rounded-lg bg-primary-500/10 text-primary-400">
                  <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                </div>
                <div className="min-w-0 flex-1">
                  <p className="text-[11.5px] font-semibold text-dark-text truncate" title={service.label}>{service.label}</p>
                  <p className="text-[9.5px] text-dark-muted line-clamp-2">{service.description}</p>
                </div>
                <span className="flex items-center gap-1 flex-shrink-0">
                  <StatusIcon status={service.status} />
                  {statusBadge(service.status)}
                </span>
              </div>

              <div className="flex flex-wrap gap-1 text-[9px] text-dark-muted">
                <span className="px-1.5 py-0.5 rounded bg-dark-bg border border-dark-border font-mono">
                  port {service.self_hosted ? 'self' : service.port || 'not set'}
                </span>
                <span className="px-1.5 py-0.5 rounded bg-dark-bg border border-dark-border font-mono">
                  {service.subdomain ? service.subdomain : 'no subdomain'}
                </span>
                {service.latency_ms !== null && service.latency_ms !== undefined && (
                  <span className="px-1.5 py-0.5 rounded bg-dark-bg border border-dark-border font-mono">
                    {service.latency_ms} ms
                  </span>
                )}
                {service.detail && (
                  <span className="px-1.5 py-0.5 rounded bg-dark-bg border border-dark-border">{service.detail}</span>
                )}
              </div>

              <div className="flex gap-1.5 flex-wrap mt-auto">
                <a className="btn-secondary !text-[10px] !px-2 !py-0.5" href={service.subdomain_url} target="_blank" rel="noopener">
                  Subdomain
                </a>
                <a className="btn-secondary !text-[10px] !px-2 !py-0.5" href={service.direct_url} target="_blank" rel="noopener">
                  Direct port
                </a>
                {isAdmin && !service.self_hosted && (
                  <button className="btn-secondary !text-[10px] !px-2 !py-0.5" onClick={() => (isEditing ? setEditing(null) : startEdit(service))}>
                    {isEditing ? 'Cancel' : 'Configure'}
                  </button>
                )}
              </div>

              {isEditing && (
                <div className="grid grid-cols-2 gap-1.5 items-end border-t border-dark-border pt-2">
                  <label className="text-[9px] uppercase tracking-wider text-dark-muted">
                    Port
                    <input
                      className="input !text-[10px] mt-0.5"
                      type="number"
                      min={1}
                      max={65535}
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                    />
                  </label>
                  <label className="text-[9px] uppercase tracking-wider text-dark-muted">
                    Subdomain
                    <input
                      className="input !text-[10px] mt-0.5"
                      type="text"
                      value={subdomain}
                      onChange={(e) => setSubdomain(e.target.value)}
                    />
                  </label>
                  <button className="btn-primary !text-[10px] !px-2 !py-0.5 col-span-2" disabled={busy} onClick={() => save(service.key)}>
                    Save
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <div className="pt-1 border-t border-dark-border">
        <p className="text-[9px] uppercase tracking-wider text-dark-muted mb-1.5">Users, roles and feature grants</p>
        <SuperAdminAccess isAdmin={isAdmin} />
      </div>
    </div>
  );
}

export default SuperAdmin;
